package pkgtype

import (
	"testing"

	"github.com/stretchr/testify/assert"

	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestIsOS(t *testing.T) {
	tests := []struct {
		typ  syftPkg.Type
		want bool
	}{
		{typ: syftPkg.DebPkg, want: true},
		{typ: syftPkg.RpmPkg, want: true},
		{typ: syftPkg.PortagePkg, want: true},
		{typ: syftPkg.AlpmPkg, want: true},
		{typ: syftPkg.ApkPkg, want: true},
		{typ: syftPkg.KbPkg, want: true},
		{typ: syftPkg.PythonPkg, want: false},
		{typ: syftPkg.GoModulePkg, want: false},
		{typ: syftPkg.BinaryPkg, want: false},
		{typ: syftPkg.NpmPkg, want: false},
		{typ: syftPkg.UnknownPkg, want: false},
	}
	for _, tt := range tests {
		t.Run(string(tt.typ), func(t *testing.T) {
			assert.Equal(t, tt.want, IsOS(tt.typ))
		})
	}
}
