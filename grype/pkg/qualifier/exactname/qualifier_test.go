package exactname

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/pkg"
)

func TestExactNameSatisfied(t *testing.T) {
	q := New("example.com/Owner/Module")

	satisfied, err := q.Satisfied(pkg.Package{Name: "example.com/Owner/Module"})
	require.NoError(t, err)
	require.True(t, satisfied)

	satisfied, err = q.Satisfied(pkg.Package{Name: "example.com/owner/module"})
	require.NoError(t, err)
	require.False(t, satisfied)
}
