package v6

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlobWriter_AddBlobs(t *testing.T) {
	db := setupTestStore(t).db
	writer := newBlobStore(db)

	obj1 := map[string]string{"key": "value1"}
	obj2 := map[string]string{"key": "value2"}

	blob1 := newBlob(obj1)
	blob2 := newBlob(obj2)
	blob3 := newBlob(obj1) // same as blob1

	err := writer.addBlobs(blob1, blob2, blob3)
	require.NoError(t, err)

	require.NotZero(t, blob1.ID)
	require.Equal(t, blob1.ID, blob3.ID) // blob3 should have the same ID as blob1 (natural deduplication)

	var result1 Blob
	require.NoError(t, db.Where("id = ?", blob1.ID).First(&result1).Error)
	assert.Equal(t, blob1.Value, result1.Value)

	var result2 Blob
	require.NoError(t, db.Where("id = ?", blob2.ID).First(&result2).Error)
	assert.Equal(t, blob2.Value, result2.Value)
}

func TestBlobStore_attachBlobValue_batched(t *testing.T) {
	db := setupTestStore(t).db
	s := newBlobStore(db)

	cveIDs := []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"}
	var blobs []*Blob
	for _, cveID := range cveIDs {
		blobs = append(blobs, newBlob(VulnerabilityBlob{ID: cveID}))
	}
	require.NoError(t, s.addBlobs(blobs...))

	// include handles that share a blob to exercise ID deduplication
	expected := append(slices.Clone(cveIDs), cveIDs[0], cveIDs[3])
	var handles []*VulnerabilityHandle
	var bs []blobable
	for _, b := range append(blobs, blobs[0], blobs[3]) {
		h := &VulnerabilityHandle{BlobID: b.ID}
		handles = append(handles, h)
		bs = append(bs, h)
	}

	require.NoError(t, s.attachBlobValue(bs...))

	for i, h := range handles {
		require.NotNil(t, h.BlobValue, "handle %d missing blob value", i)
		assert.Equal(t, expected[i], h.BlobValue.ID)
	}

	// query more IDs than SQLite allows bind parameters for (SQLITE_MAX_VARIABLE_NUMBER = 32766),
	// the extra IDs don't need to exist in the db
	const sqliteMaxVariables = 32766
	var ids []ID
	for _, b := range blobs {
		ids = append(ids, b.ID)
	}
	nextID := blobs[len(blobs)-1].ID + 1
	for i := range sqliteMaxVariables {
		ids = append(ids, nextID+ID(i))
	}
	require.Greater(t, len(ids), maxBlobIDsPerQuery)

	got, err := s.getBlobValues(ids...)
	require.NoError(t, err)
	assert.Len(t, got, len(blobs))
}

func TestBlob_computeDigest(t *testing.T) {
	assert.Equal(t, "xxh64:0e6882304e9adbd5", Blob{Value: "test content"}.computeDigest())

	assert.Equal(t, "xxh64:ea0c19ae9fbd93b3", Blob{Value: "different content"}.computeDigest())
}
