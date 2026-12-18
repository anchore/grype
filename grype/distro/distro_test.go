package distro

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/internal/stringutil"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
)

func testFixChannels() []FixChannel {
	return DefaultFixChannels()
}

func Test_NewDistroFromRelease(t *testing.T) {
	tests := []struct {
		name      string
		release   linux.Release
		channels  []FixChannel
		expected  *Distro
		minor     string
		major     string
		expectErr require.ErrorAssertionFunc
	}{
		{
			name: "go case: derive version from version-id",
			release: linux.Release{
				ID:        "centos",
				VersionID: "8",
				Version:   "7",
				IDLike:    []string{"rhel"},
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    CentOS,
				Version: "8",
				IDLike:  []string{"redhat"},
			},
			major: "8",
			minor: "",
		},
		{
			name: "fallback to release name when release id is missing",
			release: linux.Release{
				Name:      "windows",
				VersionID: "8",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    Windows,
				Version: "8",
			},
			major: "8",
			minor: "",
		},
		{
			name: "fallback to version when version-id missing",
			release: linux.Release{
				ID:      "centos",
				Version: "8",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    CentOS,
				Version: "8",
			},
			major: "8",
			minor: "",
		},
		{
			// this enables matching on multiple OS versions at once
			name: "missing version or label version is allowed",
			release: linux.Release{
				ID: "centos",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type: CentOS,
			},
		},
		{
			name: "missing distro identifiers results in error",
			release: linux.Release{
				VersionID: "8",
			},
			channels:  testFixChannels(),
			expectErr: require.Error,
		},
		{
			name: "unknown distro ID is preserved without version",
			release: linux.Release{
				ID:        "fake-distro",
				VersionID: "",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type: Type("fake-distro"),
			},
		},
		{
			name: "unknown distro ID with version is preserved",
			release: linux.Release{
				ID:        "bogosity",
				VersionID: "8",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    Type("bogosity"),
				Version: "8",
			},
			major: "8",
			minor: "",
		},
		{
			// syft -o json debian:testing | jq .distro
			name: "unstable debian",
			release: linux.Release{
				ID:              "debian",
				VersionID:       "",
				Version:         "",
				PrettyName:      "Debian GNU/Linux trixie/sid",
				VersionCodename: "trixie",
				Name:            "Debian GNU/Linux",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:     Debian,
				Codename: "trixie",
			},
			major: "",
			minor: "",
		},
		{
			name: "azure linux 3",
			release: linux.Release{
				ID:        "azurelinux",
				Version:   "3.0.20240417",
				VersionID: "3.0",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    Azure,
				Version: "3.0",
			},
			major: "3",
			minor: "0",
		},
		{
			name: "eus hint ignored when configured to never apply",
			release: linux.Release{
				ID:              "rhel",
				Version:         "9.4",
				ExtendedSupport: true,
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:     RedHat,
				Version:  "9.4",
				Channels: names("eus"),
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus hinted at as attribute",
			release: linux.Release{
				ID:              "rhel",
				Version:         "9.4",
				ExtendedSupport: true,
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelConditionallyEnabled,
				},
			},
			expected: &Distro{
				Type:     RedHat,
				Version:  "9.4",
				Channels: names("eus"),
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus embedded in the version",
			release: linux.Release{
				ID:      "rhel",
				Version: "9.4+eus",
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelConditionallyEnabled,
				},
			},
			expected: &Distro{
				Type:     RedHat,
				Version:  "9.4",
				Channels: names("eus"),
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus hinted at as attribute (always apply)",
			release: linux.Release{
				ID:              "rhel",
				Version:         "9.4",
				ExtendedSupport: true,
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelAlwaysEnabled, // important!
				},
			},
			expected: &Distro{
				Type:     RedHat,
				Version:  "9.4",
				Channels: names("eus"),
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus embedded in the version (always apply)",
			release: linux.Release{
				ID:      "rhel",
				Version: "9.4+eus",
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelAlwaysEnabled, // important!
				},
			},
			expected: &Distro{
				Type:     RedHat,
				Version:  "9.4",
				Channels: names("eus"),
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus hinted at as attribute (never apply)",
			release: linux.Release{
				ID:              "rhel",
				Version:         "9.4",
				ExtendedSupport: true,
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelNeverEnabled, // important!
				},
			},
			expected: &Distro{
				Type:    RedHat,
				Version: "9.4",
			},
			major: "9",
			minor: "4",
		},
		{
			name: "eus embedded in the version (never apply)",
			release: linux.Release{
				ID:      "rhel",
				Version: "9.4+eus",
			},
			channels: []FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: ChannelNeverEnabled, // important!
				},
			},
			expected: &Distro{
				Type:    RedHat,
				Version: "9.4",
			},
			major: "9",
			minor: "4",
		},
		{
			name: "esm hinted at as attribute (ubuntu pro), nil version window applies",
			release: linux.Release{
				ID:              "ubuntu",
				Version:         "16.04",
				ExtendedSupport: true,
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:     Ubuntu,
				Version:  "16.04",
				Channels: names("esm"),
			},
			major: "16",
			minor: "04",
		},
		{
			name: "esm not applied for non-pro ubuntu (auto, no extended support)",
			release: linux.Release{
				ID:      "ubuntu",
				Version: "16.04",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:    Ubuntu,
				Version: "16.04",
			},
			major: "16",
			minor: "04",
		},
		{
			name: "esm embedded in the version",
			release: linux.Release{
				ID:      "ubuntu",
				Version: "16.04+esm",
			},
			channels: testFixChannels(),
			expected: &Distro{
				Type:     Ubuntu,
				Version:  "16.04",
				Channels: names("esm"),
			},
			major: "16",
			minor: "04",
		},
		{
			// force-on (GRYPE_FIX_CHANNEL_UBUNTU_ESM_APPLY=always): esm applies even for a base ubuntu with no
			// extended-support hint and no +esm suffix.
			name: "esm applied for non-pro ubuntu (always apply)",
			release: linux.Release{
				ID:      "ubuntu",
				Version: "16.04",
			},
			channels: []FixChannel{
				{
					Name:  "esm",
					IDs:   []string{"ubuntu"},
					Apply: ChannelAlwaysEnabled, // important!
				},
			},
			expected: &Distro{
				Type:     Ubuntu,
				Version:  "16.04",
				Channels: names("esm"),
			},
			major: "16",
			minor: "04",
		},
		{
			name: "v versionID prefix postmarketos",
			release: linux.Release{
				ID:        "postmarketos",
				VersionID: "v24.06",
			},
			expected: &Distro{
				Type:    PostmarketOS,
				Version: "v24.06",
			},
			major: "24",
			minor: "06",
		},
		{
			name: "edge as versionID prefix postmarketos",
			release: linux.Release{
				ID:        "postmarketos",
				VersionID: "edge",
			},
			expected: &Distro{
				Type:    PostmarketOS,
				Version: "edge",
			},
			major: "",
			minor: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.expectErr == nil {
				tt.expectErr = require.NoError
			}

			distro, err := NewFromRelease(tt.release, tt.channels)
			tt.expectErr(t, err)
			if err != nil {
				return
			}

			if d := cmp.Diff(tt.expected, distro, cmpopts.IgnoreUnexported(Distro{})); d != "" {
				t.Errorf("unexpected result: %s", d)
			}
			assert.Equal(t, tt.major, distro.MajorVersion(), "unexpected major version")
			assert.Equal(t, tt.minor, distro.MinorVersion(), "unexpected minor version")
		})
	}
}

func Test_NewDistroFromRelease_DoesNotPanicOnInvalidRHELVersionID(t *testing.T) {
	require.NotPanics(t, func() {
		d, err := NewFromRelease(linux.Release{
			ID:        "rhel",
			VersionID: "7.cv00",
		}, testFixChannels())
		require.NoError(t, err)
		assert.Equal(t, RedHat, d.Type)
		assert.Equal(t, "7.cv00", d.Version)
	})
}

func Test_NewDistroFromRelease_Coverage(t *testing.T) {
	observedDistros := stringutil.NewStringSet()
	definedDistros := stringutil.NewStringSet()

	for _, distroType := range All {
		definedDistros.Add(string(distroType))
	}

	// Somewhat cheating with Windows. There is no support for detecting/parsing a Windows OS, so it is not
	// possible to comply with this test unless it is added manually to the "observed distros"
	definedDistros.Remove(string(Windows))

	// RapidFort distro types are never detected from /etc/os-release; they are applied via
	// source-metadata distro identifiers (the base image keeps its real os-release)
	definedDistros.Remove(string(RapidFortUbuntu))
	definedDistros.Remove(string(RapidFortAlpine))
	definedDistros.Remove(string(RapidFortDebian))
	definedDistros.Remove(string(RapidFortRedHat))
	definedDistros.Remove(string(RapidFortRockyLinux))
	definedDistros.Remove(string(RapidFortAlmaLinux))
	definedDistros.Remove(string(RapidFortOracleLinux))
	definedDistros.Remove(string(RapidFortAmazonLinux))

	tests := []struct {
		Name         string
		Type         Type
		Version      string
		LabelVersion string
	}{
		{
			Name:    "testdata/os/alpine",
			Type:    Alpine,
			Version: "3.11.6",
		},
		{
			Name:    "testdata/os/dhi",
			Type:    DHI,
			Version: "3.24",
		},
		{
			Name:    "testdata/os/dhi-debian",
			Type:    DHI,
			Version: "13",
		},
		{
			Name:    "testdata/os/alpine-edge",
			Type:    Alpine,
			Version: "3.22.0_alpha20250108",
		},
		{
			Name:    "testdata/os/amazon",
			Type:    AmazonLinux,
			Version: "2",
		},
		{
			Name:    "testdata/os/busybox",
			Type:    Busybox,
			Version: "1.31.1",
		},
		{
			Name:    "testdata/os/centos",
			Type:    CentOS,
			Version: "8",
		},
		{
			Name:    "testdata/os/debian",
			Type:    Debian,
			Version: "8",
		},
		{
			Name:         "testdata/os/debian-sid",
			Type:         Debian,
			LabelVersion: "trixie",
		},
		{
			Name:    "testdata/os/fedora",
			Type:    Fedora,
			Version: "31",
		},
		{
			Name:    "testdata/os/redhat",
			Type:    RedHat,
			Version: "7.3",
		},
		{
			Name:         "testdata/os/ubuntu",
			Type:         Ubuntu,
			Version:      "20.04",
			LabelVersion: "focal",
		},
		{
			Name:    "testdata/os/oraclelinux",
			Type:    OracleLinux,
			Version: "8.3",
		},
		{
			Name:    "testdata/os/custom",
			Type:    Scientific,
			Version: "8",
		},
		{
			Name:    "testdata/os/opensuse-leap",
			Type:    OpenSuseLeap,
			Version: "15.2",
		},
		{
			Name:    "testdata/os/sles",
			Type:    SLES,
			Version: "15.2",
		},
		{
			Name:    "testdata/os/photon",
			Type:    Photon,
			Version: "2.0",
		},
		{
			Name: "testdata/os/arch",
			Type: ArchLinux,
		},
		{
			Name:    "testdata/partial-fields/missing-id",
			Type:    Debian,
			Version: "8",
		},
		{
			Name:    "testdata/partial-fields/unknown-id",
			Type:    Debian,
			Version: "8",
		},
		{
			Name:    "testdata/os/centos6",
			Type:    CentOS,
			Version: "6",
		},
		{
			Name:    "testdata/os/centos5",
			Type:    CentOS,
			Version: "5.7",
		},
		{
			Name:    "testdata/os/mariner",
			Type:    Mariner,
			Version: "1.0",
		},
		{
			Name:    "testdata/os/azurelinux",
			Type:    Azure,
			Version: "3.0",
		},
		{
			Name:    "testdata/os/rockylinux",
			Type:    RockyLinux,
			Version: "8.4",
		},
		{
			Name:    "testdata/os/almalinux",
			Type:    AlmaLinux,
			Version: "8.4",
		},
		{
			Name:    "testdata/os/echo",
			Type:    Echo,
			Version: "1",
		},
		{
			Name: "testdata/os/gentoo",
			Type: Gentoo,
		},
		{
			Name:    "testdata/os/wolfi",
			Type:    Wolfi,
			Version: "20220914",
		},
		{
			Name:    "testdata/os/chainguard",
			Type:    Chainguard,
			Version: "20230214",
		},
		{
			Name:    "testdata/os/minimos",
			Type:    MinimOS,
			Version: "20241031",
		},
		{
			Name:    "testdata/os/raspbian",
			Type:    Raspbian,
			Version: "9",
		},
		{
			Name:    "testdata/os/scientific",
			Type:    Scientific,
			Version: "7.5",
		},
		{
			Name:    "testdata/os/scientific6",
			Type:    Scientific,
			Version: "6.10",
		},
		{
			Name:    "testdata/os/secureos",
			Type:    SecureOS,
			Version: "2025.09.09",
		},
		{
			Name:    "testdata/os/postmarketos",
			Type:    PostmarketOS,
			Version: "v25.06",
		},
		{
			Name:         "testdata/os/postmarketos-edge",
			Type:         PostmarketOS,
			Version:      "edge",
			LabelVersion: "edge",
		},
		{
			Name:    "testdata/os/hummingbird",
			Type:    Hummingbird,
			Version: "20251124",
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			s, err := directorysource.NewFromPath(tt.Name)
			require.NoError(t, err)

			resolver, err := s.FileResolver(source.SquashedScope)
			require.NoError(t, err)

			// make certain syft and pick up on the raw information we need
			release := linux.IdentifyRelease(resolver)
			require.NotNil(t, release, "empty linux release info")

			// craft a new distro from the syft raw info
			d, err := NewFromRelease(*release, testFixChannels())
			require.NoError(t, err)

			observedDistros.Add(d.Type.String())

			assert.Equal(t, tt.Type, d.Type, "unexpected distro type")
			assert.Equal(t, tt.LabelVersion, d.LabelVersion(), "unexpected label version")
			assert.Equal(t, tt.Version, d.Version, "unexpected version")
		})
	}

	// ensure that test cases stay in sync with the distros that can be identified
	if len(observedDistros) < len(definedDistros) {
		for _, d := range definedDistros.ToSlice() {
			t.Logf("   defined: %s", d)
		}
		for _, d := range observedDistros.ToSlice() {
			t.Logf("   observed: %s", d)
		}
		t.Errorf("distro coverage incomplete (defined=%d, coverage=%d)", len(definedDistros), len(observedDistros))
	}
}

func TestDistro_FullVersion(t *testing.T) {

	tests := []struct {
		version  string
		expected string
	}{
		{
			version:  "8",
			expected: "8",
		},
		{
			version:  "18.04",
			expected: "18.04",
		},
		{
			version:  "0",
			expected: "0",
		},
		{
			version:  "18.1.2",
			expected: "18.1.2",
		},
	}

	for _, test := range tests {
		t.Run(test.version, func(t *testing.T) {
			d, err := NewFromRelease(linux.Release{
				ID:      "centos",
				Version: test.version,
			}, testFixChannels())
			require.NoError(t, err)
			assert.Equal(t, test.expected, d.Version)
		})
	}

}

func TestDistro_MajorVersion(t *testing.T) {

	tests := []struct {
		version  string
		expected string
	}{
		{
			version:  "8",
			expected: "8",
		},
		{
			version:  "18.04",
			expected: "18",
		},
		{
			version:  "0",
			expected: "0",
		},
		{
			version:  "18.1.2",
			expected: "18",
		},
	}

	for _, test := range tests {
		t.Run(test.version, func(t *testing.T) {
			d, err := NewFromRelease(linux.Release{
				ID:      "centos",
				Version: test.version,
			}, testFixChannels())
			require.NoError(t, err)
			assert.Equal(t, test.expected, d.MajorVersion())

		})
	}

}

func names(ns ...string) []string {
	return ns
}

func TestParseDistroString(t *testing.T) {
	tests := []struct {
		name            string
		input           string
		expectedName    string
		expectedVersion string
	}{
		{
			name:            "hyphen separator",
			input:           "debian-11",
			expectedName:    "debian",
			expectedVersion: "11",
		},
		{
			name:            "colon separator",
			input:           "debian:11",
			expectedName:    "debian",
			expectedVersion: "11",
		},
		{
			name:            "at separator",
			input:           "debian@11",
			expectedName:    "debian",
			expectedVersion: "11",
		},
		{
			name:            "no separator",
			input:           "debian",
			expectedName:    "debian",
			expectedVersion: "",
		},
		{
			name:            "with major.minor version",
			input:           "ubuntu-20.04",
			expectedName:    "ubuntu",
			expectedVersion: "20.04",
		},
		{
			name:            "with codename",
			input:           "ubuntu@focal",
			expectedName:    "ubuntu",
			expectedVersion: "focal",
		},
		{
			name:            "with channels",
			input:           "rhel:9.4+eus",
			expectedName:    "rhel",
			expectedVersion: "9.4+eus",
		},
		{
			name:            "opensuse-leap with hyphen separator",
			input:           "opensuse-leap-15.2",
			expectedName:    "opensuse-leap",
			expectedVersion: "15.2",
		},
		{
			name:            "opensuse-leap with colon separator",
			input:           "opensuse-leap:15.2",
			expectedName:    "opensuse-leap",
			expectedVersion: "15.2",
		},
		{
			name:            "opensuse-leap with at separator",
			input:           "opensuse-leap@15.2",
			expectedName:    "opensuse-leap",
			expectedVersion: "15.2",
		},
		{
			name:            "opensuse-leap without version",
			input:           "opensuse-leap",
			expectedName:    "opensuse-leap",
			expectedVersion: "",
		},
		{
			name:            "opensuse-leap with mixed case",
			input:           "OpenSUSE-Leap-15.2",
			expectedName:    "opensuse-leap",
			expectedVersion: "15.2",
		},
		{
			name:            "rapidfort-ubuntu with colon separator",
			input:           "rapidfort-ubuntu:20.04",
			expectedName:    "rapidfort-ubuntu",
			expectedVersion: "20.04",
		},
		{
			name:            "rapidfort-redhat with at separator and channel",
			input:           "rapidfort-redhat@9+fc43",
			expectedName:    "rapidfort-redhat",
			expectedVersion: "9+fc43",
		},
		{
			name:            "rapidfort-debian with hyphen separator",
			input:           "rapidfort-debian-12",
			expectedName:    "rapidfort-debian",
			expectedVersion: "12",
		},
		{
			name:            "rapidfort-alpine without version",
			input:           "rapidfort-alpine",
			expectedName:    "rapidfort-alpine",
			expectedVersion: "",
		},
		{
			name:            "empty string",
			input:           "",
			expectedName:    "",
			expectedVersion: "",
		},
		{
			name:            "with whitespace",
			input:           "  debian : 11  ",
			expectedName:    "debian",
			expectedVersion: "11",
		},
		{
			name:            "multiple separators uses first",
			input:           "debian-11:test",
			expectedName:    "debian",
			expectedVersion: "11:test",
		},
		{
			name:            "rhel with hyphen",
			input:           "rhel-8",
			expectedName:    "rhel",
			expectedVersion: "8",
		},
		{
			name:            "centos with colon",
			input:           "centos:7",
			expectedName:    "centos",
			expectedVersion: "7",
		},
		{
			name:            "alpine with at",
			input:           "alpine@3.11",
			expectedName:    "alpine",
			expectedVersion: "3.11",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, version := ParseDistroString(tt.input)
			assert.Equal(t, tt.expectedName, name, "unexpected name")
			assert.Equal(t, tt.expectedVersion, version, "unexpected version")
		})
	}
}

// Test_parseVersion_shortVersionNoPanic guards against a process-crashing panic
// (index out of range) in parseVersion when a version reduces to an empty string
// after the "v" prefix is trimmed. Such values are fully attacker-controlled: they
// arrive from an artifact's /etc/os-release VERSION_ID (dir/image scans) or from the
// "distro.versionID" field of a syft-JSON SBOM (sbom: input). Because distro
// construction happens in the pre-match parsing phase, which is not wrapped in a
// panic recover, an unguarded index panic terminates the whole grype process.
func Test_parseVersion_shortVersionNoPanic(t *testing.T) {
	inputs := []string{"v", "V", "v+eus", "v+1", "+", ""}
	for _, in := range inputs {
		t.Run(in, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, _, _, _ = parseVersion(in)
			})
		})
	}
}

// Test_NewFromRelease_shortVersionIDNoPanic reproduces the end-to-end reachability:
// a recognized distro ID with a VERSION_ID that becomes empty after trimming the "v"
// prefix must not crash the process during distro construction.
func Test_NewFromRelease_shortVersionIDNoPanic(t *testing.T) {
	releases := []linux.Release{
		{ID: "alpine", VersionID: "v"},   // no Version -> fallback selects VersionID="v"
		{ID: "alpine", VersionID: "v+1"}, // channel suffix leaves an empty core version
		{ID: "ubuntu", VersionID: "v", Version: "v"},
	}
	for _, r := range releases {
		require.NotPanics(t, func() {
			_, _ = NewFromRelease(r, testFixChannels())
		})
	}
}

// Test_NewFromNameVersion_channels covers the user-supplied distro string forms that reach this
// constructor: the --distro flag, the purl "distro" qualifier, and grype db search --distro. A
// channel suffix must survive regardless of whether the version part is a number or a codename.
func Test_NewFromNameVersion_channels(t *testing.T) {
	tests := []struct {
		name             string
		distroName       string
		version          string
		expectedVersion  string
		expectedCodename string
		expectedChannels []string
	}{
		{
			name:            "version only",
			distroName:      "ubuntu",
			version:         "22.04",
			expectedVersion: "22.04",
		},
		{
			name:             "version with channel",
			distroName:       "ubuntu",
			version:          "22.04+esm",
			expectedVersion:  "22.04",
			expectedChannels: []string{"esm"},
		},
		{
			name:             "codename only",
			distroName:       "ubuntu",
			version:          "jammy",
			expectedCodename: "jammy",
		},
		{
			// the regression: "jammy+esm" used to become the codename verbatim, dropping the channel
			// and matching no OS record at all
			name:             "codename with channel",
			distroName:       "ubuntu",
			version:          "jammy+esm",
			expectedCodename: "jammy",
			expectedChannels: []string{"esm"},
		},
		{
			name:             "codename with multiple channels",
			distroName:       "ubuntu",
			version:          "jammy+esm,other",
			expectedCodename: "jammy",
			expectedChannels: []string{"esm", "other"},
		},
		{
			name:             "version with multiple channels",
			distroName:       "ubuntu",
			version:          "22.04+esm+other",
			expectedVersion:  "22.04",
			expectedChannels: []string{"esm", "other"},
		},
		{
			name:             "rhel eus",
			distroName:       "rhel",
			version:          "9+eus",
			expectedVersion:  "9",
			expectedChannels: []string{"eus"},
		},
		{
			name:             "bare channel with no version",
			distroName:       "ubuntu",
			version:          "+esm",
			expectedChannels: []string{"esm"},
		},
		{
			name:       "empty version",
			distroName: "ubuntu",
			version:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := NewFromNameVersion(tt.distroName, tt.version)

			require.NotNil(t, d)
			assert.Equal(t, tt.expectedVersion, d.Version, "unexpected version")
			assert.Equal(t, tt.expectedCodename, d.Codename, "unexpected codename")
			if d := cmp.Diff(tt.expectedChannels, d.Channels, cmpopts.EquateEmpty()); d != "" {
				assert.Fail(t, "unexpected channels", d)
			}
		})
	}
}

func Test_NewFromRelease_supportEnd(t *testing.T) {
	supportEnd := time.Date(2024, 5, 14, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		release  linux.Release
		expected *time.Time
	}{
		{
			name:     "parses the SUPPORT_END date",
			release:  linux.Release{ID: "fedora", VersionID: "38", SupportEnd: "2024-05-14"},
			expected: &supportEnd,
		},
		{
			name:     "tolerates surrounding whitespace",
			release:  linux.Release{ID: "fedora", VersionID: "38", SupportEnd: "  2024-05-14  "},
			expected: &supportEnd,
		},
		{
			name:    "absent SUPPORT_END",
			release: linux.Release{ID: "fedora", VersionID: "38"},
		},
		{
			name:    "malformed SUPPORT_END is ignored",
			release: linux.Release{ID: "fedora", VersionID: "38", SupportEnd: "May 2024"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := NewFromRelease(tt.release, testFixChannels())
			require.NoError(t, err)
			assert.Equal(t, tt.expected, d.SupportEnd)
		})
	}
}

func TestDistro_ID(t *testing.T) {
	tests := []struct {
		name string
		d    Distro
		want string
	}{
		{
			name: "known mapped distro uses release ID",
			d:    Distro{Type: RedHat},
			want: "rhel",
		},
		{
			name: "alias-only distro falls back to type string",
			d:    Distro{Type: Windows},
			want: "windows",
		},
		{
			name: "unknown preserved distro returns original ID",
			d:    Distro{Type: Type("fake-distro")},
			want: "fake-distro",
		},
		{
			name: "empty distro type returns empty ID",
			d:    Distro{},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.d.ID())
		})
	}
}
