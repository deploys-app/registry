package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
)

// memObjects is an in-memory GCS listing with the same prefix and delimiter
// rules as ObjectIterator: a name under prefix that contains the delimiter
// is reported once as a directory entry (empty name), not as an object.
type memObjects struct {
	objs       map[string]struct{}
	queries    []*storage.Query
	deletes    []string
	failDelete map[string]error
	listErr    error
}

func newMemObjects(names ...string) *memObjects {
	m := &memObjects{
		objs:       make(map[string]struct{}, len(names)),
		failDelete: map[string]error{},
	}
	for _, name := range names {
		m.objs[name] = struct{}{}
	}
	return m
}

func (m *memObjects) list(_ context.Context, q *storage.Query, yield func(name string) error) error {
	if m.listErr != nil {
		return m.listErr
	}
	m.queries = append(m.queries, &storage.Query{
		Prefix:     q.Prefix,
		Delimiter:  q.Delimiter,
		Projection: q.Projection,
	})

	names := make([]string, 0, len(m.objs))
	for name := range m.objs {
		names = append(names, name)
	}
	slices.Sort(names)

	seenDir := map[string]struct{}{}
	for _, name := range names {
		if !strings.HasPrefix(name, q.Prefix) {
			continue
		}
		rest := strings.TrimPrefix(name, q.Prefix)
		if q.Delimiter != "" {
			if before, _, ok := strings.Cut(rest, q.Delimiter); ok {
				dir := q.Prefix + before + q.Delimiter
				if _, seen := seenDir[dir]; seen {
					continue
				}
				seenDir[dir] = struct{}{}
				if err := yield(""); err != nil {
					return err
				}
				continue
			}
		}
		if err := yield(name); err != nil {
			return err
		}
	}
	return nil
}

func (m *memObjects) delete(_ context.Context, name string) error {
	m.deletes = append(m.deletes, name)
	if name == "" {
		return errors.New("storage: object name is empty")
	}
	if err := m.failDelete[name]; err != nil {
		return err
	}
	if _, ok := m.objs[name]; !ok {
		return storage.ErrObjectNotExist
	}
	delete(m.objs, name)
	return nil
}

func sameNames(got, want []string) bool {
	g := slices.Clone(got)
	w := slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

func TestDeleteRepositoryObjectsLeavesNestedRepositories(t *testing.T) {
	store := newMemObjects(
		"proj/app/blobs/sha256:parent",
		"proj/app/manifests/sha256:parent",
		"proj/app/manifests/latest",
		"proj/app/worker/blobs/sha256:child",
		"proj/app/worker/manifests/sha256:child",
		"proj/app/worker/manifests/v1",
		"proj/app/blobs/extra/blobs/sha256:underblobs",
		"proj/app/manifests/extra/manifests/sha256:undermanifests",
		"proj/application/blobs/sha256:sibling",
		"proj/application/manifests/latest",
		"_uploads/uuid/1",
	)

	if err := deleteRepositoryObjects(t.Context(), store, "proj/app"); err != nil {
		t.Fatalf("delete proj/app: %v", err)
	}

	wantDeleted := []string{
		"proj/app/blobs/sha256:parent",
		"proj/app/manifests/sha256:parent",
		"proj/app/manifests/latest",
	}
	if !sameNames(store.deletes, wantDeleted) {
		t.Fatalf("deleted = %v, want %v", store.deletes, wantDeleted)
	}

	wantRemaining := []string{
		"proj/app/worker/blobs/sha256:child",
		"proj/app/worker/manifests/sha256:child",
		"proj/app/worker/manifests/v1",
		"proj/app/blobs/extra/blobs/sha256:underblobs",
		"proj/app/manifests/extra/manifests/sha256:undermanifests",
		"proj/application/blobs/sha256:sibling",
		"proj/application/manifests/latest",
		"_uploads/uuid/1",
	}
	remaining := make([]string, 0, len(store.objs))
	for name := range store.objs {
		remaining = append(remaining, name)
	}
	if !sameNames(remaining, wantRemaining) {
		t.Fatalf("remaining = %v, want %v", remaining, wantRemaining)
	}

	if len(store.queries) != 2 {
		t.Fatalf("queries = %d, want 2", len(store.queries))
	}
	wantPrefix := []string{"proj/app/blobs/", "proj/app/manifests/"}
	for i, q := range store.queries {
		if q.Prefix != wantPrefix[i] || q.Delimiter != "/" || q.Projection != storage.ProjectionNoACL {
			t.Errorf("query %d = prefix %q delimiter %q projection %v", i, q.Prefix, q.Delimiter, q.Projection)
		}
	}
}

func TestDeleteRepositoryObjectsOfChildLeavesParent(t *testing.T) {
	store := newMemObjects(
		"proj/app/blobs/sha256:parent",
		"proj/app/manifests/latest",
		"proj/app/worker/blobs/sha256:child",
		"proj/app/worker/manifests/sha256:child",
		"proj/app/worker/manifests/v1",
	)

	if err := deleteRepositoryObjects(t.Context(), store, "proj/app/worker"); err != nil {
		t.Fatalf("delete proj/app/worker: %v", err)
	}

	wantDeleted := []string{
		"proj/app/worker/blobs/sha256:child",
		"proj/app/worker/manifests/sha256:child",
		"proj/app/worker/manifests/v1",
	}
	if !sameNames(store.deletes, wantDeleted) {
		t.Fatalf("deleted = %v, want %v", store.deletes, wantDeleted)
	}
	for _, name := range []string{"proj/app/blobs/sha256:parent", "proj/app/manifests/latest"} {
		if _, ok := store.objs[name]; !ok {
			t.Errorf("parent object %s was deleted", name)
		}
	}
}

func TestDeleteRepositoryObjectsIgnoresNotFound(t *testing.T) {
	store := newMemObjects(
		"proj/app/blobs/sha256:gone",
		"proj/app/blobs/sha256:keep-going",
		"proj/app/manifests/latest",
		"proj/app/worker/blobs/sha256:child",
	)
	store.failDelete["proj/app/blobs/sha256:gone"] = storage.ErrObjectNotExist

	if err := deleteRepositoryObjects(t.Context(), store, "proj/app"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	for _, name := range []string{"proj/app/blobs/sha256:keep-going", "proj/app/manifests/latest"} {
		if _, ok := store.objs[name]; ok {
			t.Errorf("object %s still present", name)
		}
	}
	if _, ok := store.objs["proj/app/worker/blobs/sha256:child"]; !ok {
		t.Fatal("nested repository blob was deleted")
	}
}

func TestDeleteRepositoryObjectsStopsOnDeleteError(t *testing.T) {
	store := newMemObjects(
		"proj/app/blobs/sha256:parent",
		"proj/app/manifests/latest",
		"proj/app/worker/manifests/v1",
	)
	store.failDelete["proj/app/blobs/sha256:parent"] = errors.New("boom")

	err := deleteRepositoryObjects(t.Context(), store, "proj/app")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want boom", err)
	}
	if _, ok := store.objs["proj/app/manifests/latest"]; !ok {
		t.Fatal("manifest deleted after blob delete failed")
	}
	if _, ok := store.objs["proj/app/worker/manifests/v1"]; !ok {
		t.Fatal("nested manifest deleted")
	}
	if len(store.queries) != 1 || store.queries[0].Prefix != "proj/app/blobs/" {
		t.Fatalf("queries = %+v, want only the blobs prefix", store.queries)
	}
}

func TestDeleteRepositoryObjectsReturnsListError(t *testing.T) {
	store := newMemObjects("proj/app/blobs/sha256:parent")
	store.listErr = errors.New("list failed")

	err := deleteRepositoryObjects(t.Context(), store, "proj/app")
	if err == nil || !strings.Contains(err.Error(), "list failed") {
		t.Fatalf("err = %v, want list failed", err)
	}
	if len(store.deletes) != 0 {
		t.Fatalf("deletes = %v, want none", store.deletes)
	}
}
