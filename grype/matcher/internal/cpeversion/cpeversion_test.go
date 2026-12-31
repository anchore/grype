package cpeversion

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAlpine(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{
			name:    "strips the -rN build suffix",
			version: "1.2.3-r21",
			want:    "1.2.3",
		},
		{
			name:    "strips -r0",
			version: "1.2.3-r0",
			want:    "1.2.3",
		},
		{
			name:    "version without a build suffix is unchanged",
			version: "1.2.3",
			want:    "1.2.3",
		},
		{
			name:    "empty string is unchanged",
			version: "",
			want:    "",
		},
		{
			name:    "a trailing -r with no revision still drops the suffix",
			version: "1.2.3-r",
			want:    "1.2.3",
		},
		{
			name:    "more than one -r is left alone (not a plain build suffix)",
			version: "1.2.3-r1-r2",
			want:    "1.2.3-r1-r2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Alpine(tt.version))
		})
	}
}

func TestJVM(t *testing.T) {
	tests := []struct {
		name      string
		version   string
		cpeUpdate string
		want      string
	}{
		{
			name:      "folds a pre-JEP-223 update into the version",
			version:   "1.8.0",
			cpeUpdate: "update351",
			want:      "1.8.0_351",
		},
		{
			name:      "folds update0",
			version:   "1.8.0",
			cpeUpdate: "update0",
			want:      "1.8.0_0",
		},
		{
			name:      "an update without the 'update' prefix is appended as-is",
			version:   "1.8.0",
			cpeUpdate: "20",
			want:      "1.8.0_20",
		},
		{
			name:      "empty update field leaves the version alone",
			version:   "1.8.0",
			cpeUpdate: "",
			want:      "1.8.0",
		},
		{
			name:      "the CPE 'any' marker leaves the version alone",
			version:   "1.8.0",
			cpeUpdate: "*",
			want:      "1.8.0",
		},
		{
			name:      "the CPE 'not applicable' marker leaves the version alone",
			version:   "1.8.0",
			cpeUpdate: "-",
			want:      "1.8.0",
		},
		{
			name:      "post-JEP-223 versions (no 1. prefix) are left alone",
			version:   "11.0.2",
			cpeUpdate: "update1",
			want:      "11.0.2",
		},
		{
			name:      "a version that already carries its update is left alone",
			version:   "1.8.0_351",
			cpeUpdate: "update20",
			want:      "1.8.0_351",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, JVM(tt.version, tt.cpeUpdate))
		})
	}
}
