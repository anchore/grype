package distro

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/linux"
)

func TestTypeFromRelease(t *testing.T) {

	tests := []struct {
		name    string
		release linux.Release
		want    Type
	}{
		{
			name: "DHI ID takes precedence over Alpine lineage",
			release: linux.Release{
				ID:     "dhi",
				IDLike: []string{"alpine"},
			},
			want: DHI,
		},
		{
			name: "direct ID mapping",
			release: linux.Release{
				ID: "ubuntu",
			},
			want: Ubuntu,
		},
		{
			name: "direct ID mapping rhel",
			release: linux.Release{
				ID: "rhel",
			},
			want: RedHat,
		},
		{
			name: "alias mapping",
			release: linux.Release{
				ID: "Alpine Linux",
			},
			want: Alpine,
		},
		{
			name: "alias mapping windows",
			release: linux.Release{
				ID: "windows",
			},
			want: Windows,
		},
		{
			name: "ID_LIKE mapping",
			release: linux.Release{
				ID:     "unknown-distro",
				IDLike: []string{"debian", "ubuntu"},
			},
			want: Debian,
		},
		{
			name: "ID_LIKE alias mapping",
			release: linux.Release{
				ID:     "custom-alpine",
				IDLike: []string{"Alpine Linux"},
			},
			want: Alpine,
		},
		{
			name: "fallback to name ID mapping",
			release: linux.Release{
				ID:   "unrecognized",
				Name: "fedora",
			},
			want: Fedora,
		},
		{
			name: "fallback to name alias mapping",
			release: linux.Release{
				ID:   "unrecognized",
				Name: "windows",
			},
			want: Windows,
		},
		{
			name: "empty result when release has no identifiers",
			release: linux.Release{
				VersionID: "8",
			},
			want: "",
		},
		{
			name: "empty result when release only has whitespace identifiers",
			release: linux.Release{
				ID:        "   ",
				IDLike:    []string{"  "},
				Name:      "\t",
				VersionID: "8",
			},
			want: "",
		},
		{
			name: "preserve unknown release ID when no known mapping matches",
			release: linux.Release{
				ID:   "totally-unknown",
				Name: "also-unknown",
			},
			want: Type("totally-unknown"),
		},
		{
			name: "preserve unknown release ID_LIKE when ID is empty",
			release: linux.Release{
				IDLike: []string{"custom-base"},
				Name:   "also-unknown",
			},
			want: Type("custom-base"),
		},
		{
			name: "preserve unknown release Name when ID and ID_LIKE are empty",
			release: linux.Release{
				Name: "also-unknown",
			},
			want: Type("also-unknown"),
		},
		{
			name: "case-insensitive alias mapping for windows",
			release: linux.Release{
				ID: "Windows",
			},
			want: Windows,
		},
		{
			name: "prefer ID over ID_LIKE",
			release: linux.Release{
				ID:     "ubuntu",
				IDLike: []string{"debian"},
			},
			want: Ubuntu,
		},
		{
			name: "prefer ID over name",
			release: linux.Release{
				ID:   "ubuntu",
				Name: "fedora",
			},
			want: Ubuntu,
		},
		{
			name: "prefer ID_LIKE over name",
			release: linux.Release{
				ID:     "unknown",
				IDLike: []string{"centos"},
				Name:   "fedora",
			},
			want: CentOS,
		},
		{
			name: "multiple ID_LIKE entries use first match",
			release: linux.Release{
				ID:     "unknown",
				IDLike: []string{"nonexistent", "alpine", "debian"},
			},
			want: Alpine,
		},
		{
			name: "Scientific Linux 6",
			release: linux.Release{
				Name:      "Scientific Linux",
				ID:        "scientific linux",
				IDLike:    []string{"scientific linux"},
				Version:   "6.10 Carbon",
				VersionID: "6.10",
			},
			want: Scientific,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := TypeFromRelease(tt.release)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestType_IsReleaseScoped(t *testing.T) {
	tests := []struct {
		typ  Type
		want bool
	}{
		{typ: DHI, want: true},
		{typ: Alpine, want: false},
		{typ: Debian, want: false},
		{typ: Hummingbird, want: false},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ), func(t *testing.T) {
			assert.Equal(t, tt.want, tt.typ.IsReleaseScoped())
		})
	}
}
