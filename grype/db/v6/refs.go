package v6

import (
	"slices"

	"gorm.io/gorm"
)

type ref[ID, T any] struct {
	id  *ID
	ref **T
}

type idRef[T any] ref[ID, T]

type refProvider[T, R any] func(*T) idRef[R]

type idProvider[T any] func(*T) ID

func fillRefs[T, R any](reader Reader, handles []*T, getRef refProvider[T, R], refID idProvider[R]) error {
	if len(handles) == 0 {
		return nil
	}

	// collect all ref locations and IDs
	var refs []idRef[R]
	var ids []ID
	seen := map[ID]struct{}{}
	for i := range handles {
		ref := getRef(handles[i])
		if ref.id == nil {
			continue
		}
		refs = append(refs, ref)
		id := *ref.id
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	// load a map with all id -> ref results
	db := reader.(lowLevelReader).GetDB()
	values := make([]R, 0, len(ids))
	for batchIDs := range slices.Chunk(ids, maxIDsPerQuery) {
		var batchValues []R
		if err := db.Where("id IN ?", batchIDs).Find(&batchValues).Error; err != nil {
			return err
		}
		values = append(values, batchValues...)
	}
	refsByID := map[ID]*R{}
	for i := range values {
		v := &values[i]
		id := refID(v)
		refsByID[id] = v
	}

	// assign matching refs back to the object graph
	for _, ref := range refs {
		if ref.id == nil {
			continue
		}
		incomingRef := refsByID[*ref.id]
		*ref.ref = incomingRef
	}

	return nil
}

// ptrs returns a slice of pointers to each element in the provided slice
func ptrs[T any](values []T) []*T {
	if len(values) == 0 {
		return nil
	}
	out := make([]*T, len(values))
	for i := range values {
		out[i] = &values[i]
	}
	return out
}

type lowLevelReader interface {
	GetDB() *gorm.DB
}
