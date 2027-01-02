package v6

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
)

func TestQueryBuilder_RedhatEUSReleaseLookup(t *testing.T) {
	db := setupTestStore(t).db
	oss := newOperatingSystemStore(db, newBlobStore(db))
	mainline := OperatingSystem{Name: "redhat", ReleaseID: "rhel", MajorVersion: "9"}
	eus92 := OperatingSystem{Name: "redhat", ReleaseID: "rhel", MajorVersion: "9", MinorVersion: "2", Channel: "eus"}
	eus94 := OperatingSystem{Name: "redhat", ReleaseID: "rhel", MajorVersion: "9", MinorVersion: "4", Channel: "eus"}
	alpine := OperatingSystem{Name: "alpine", MajorVersion: "3", MinorVersion: "18"}
	require.NoError(t, db.Create(&[]*OperatingSystem{&mainline, &eus92, &eus94, &alpine}).Error)

	tests := []struct {
		name     string
		distros  []distro.Distro
		expected []OperatingSystem
	}{
		{
			name:    "missing EUS minor does not select neighboring branches",
			distros: []distro.Distro{*distro.New(distro.RedHat, "9.3+eus", "")},
		},
		{
			name:    "EUS channel matching is case insensitive",
			distros: []distro.Distro{*distro.New(distro.RedHat, "9.3+EUS", "")},
		},
		{
			name:    "major-only EUS does not select an arbitrary minor",
			distros: []distro.Distro{*distro.New(distro.RedHat, "9+eus", "")},
		},
		{
			name:    "unversioned EUS does not select every branch",
			distros: []distro.Distro{*distro.New(distro.RedHat, "+eus", "")},
		},
		{
			name:     "exact EUS minor selects only its own branch",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9.2+eus", "")},
			expected: []OperatingSystem{eus92},
		},
		{
			name:     "another EUS minor selects only its own branch",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9.4+eus", "")},
			expected: []OperatingSystem{eus94},
		},
		{
			name:     "ordinary RHEL retains major-only fallback",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9.3", "")},
			expected: []OperatingSystem{mainline},
		},
		{
			name:     "major-only RHEL still matches",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9", "")},
			expected: []OperatingSystem{mainline},
		},
		{
			name:     "combined resolution query retains mainline without unrelated EUS",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9.3", ""), *distro.New(distro.RedHat, "9.3+eus", "")},
			expected: []OperatingSystem{mainline},
		},
		{
			name:     "combined resolution query retains valid EUS branch",
			distros:  []distro.Distro{*distro.New(distro.RedHat, "9.2", ""), *distro.New(distro.RedHat, "9.2+eus", "")},
			expected: []OperatingSystem{mainline, eus92},
		},
		{
			name:     "Alpine retains its existing any-minor fallback",
			distros:  []distro.Distro{*distro.New(distro.Alpine, "3.99", "")},
			expected: []OperatingSystem{alpine},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query, remaining, err := newSearchQuery([]vulnerability.Criteria{search.ByDistro(tt.distros...)}, nil)
			require.NoError(t, err)
			require.Empty(t, remaining)
			var actual []OperatingSystem
			for _, spec := range query.osSpecs {
				rows, err := oss.GetOperatingSystems(*spec)
				require.NoError(t, err)
				actual = append(actual, rows...)
			}
			require.ElementsMatch(t, tt.expected, actual)
		})
	}
}
