package v6

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFillRefs_batched(t *testing.T) {
	s := setupTestStore(t)

	pkgs := []*Package{
		{Ecosystem: "npm", Name: "pkg-1"},
		{Ecosystem: "npm", Name: "pkg-2"},
		{Ecosystem: "npm", Name: "pkg-3"},
	}
	for _, p := range pkgs {
		require.NoError(t, s.db.Create(p).Error)
	}

	// include handles that share a package to exercise ID deduplication
	var handles []*AffectedPackageHandle
	for _, p := range append(pkgs, pkgs[0], pkgs[2]) {
		handles = append(handles, &AffectedPackageHandle{PackageID: p.ID})
	}
	realHandles := len(handles)

	// reference more IDs than SQLite allows bind parameters for (SQLITE_MAX_VARIABLE_NUMBER = 32766),
	// the extra IDs don't need to exist in the db
	const sqliteMaxVariables = 32766
	nextID := pkgs[len(pkgs)-1].ID + 1
	for i := range sqliteMaxVariables {
		handles = append(handles, &AffectedPackageHandle{PackageID: nextID + ID(i)})
	}
	require.Greater(t, len(handles), maxIDsPerQuery)

	require.NoError(t, fillRefs(s, handles, affectedPackageHandlePackageRef, packageID))

	for i, h := range handles[:realHandles] {
		require.NotNil(t, h.Package, "handle %d missing package", i)
		assert.Equal(t, h.PackageID, h.Package.ID)
	}
	for _, h := range handles[realHandles:] {
		assert.Nil(t, h.Package)
	}
}
