package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func internalAPIPaths() []string {
	return []string{
		"/internal/indexManifests",
		"/internal/runBlobGC",
		"/internal/calculateProjectStorage",
		"/internal/runAll",
		"/internal/registry/deleteRepository",
		"/internal/registry/deleteManifest",
		"/internal/registry/untag",
	}
}

func TestMountInternalAPIEmptySecret(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mountInternalAPI(mux, &App{}, "")

	for _, path := range internalAPIPaths() {
		for _, authz := range []string{"", "Bearer ", "Bearer secret"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, nil)
			if authz != "" {
				req.Header.Set("Authorization", authz)
			}
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s auth %q: status = %d, want 404", path, authz, rec.Code)
			}
		}
	}
}

func TestMountInternalAPIRequiresBearer(t *testing.T) {
	t.Parallel()
	const secret = "test-internal-secret"
	mux := http.NewServeMux()
	mountInternalAPI(mux, &App{}, secret)

	for _, path := range internalAPIPaths() {
		for _, authz := range []string{"", "Bearer", "Bearer wrong", "bearer " + secret, "Bearer " + secret + " "} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, nil)
			if authz != "" {
				req.Header.Set("Authorization", authz)
			}
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s auth %q: status = %d, want 401", path, authz, rec.Code)
			}
		}
	}
}

func TestMountInternalAPIAcceptsBearer(t *testing.T) {
	t.Parallel()
	const secret = "test-internal-secret"
	mux := http.NewServeMux()
	mountInternalAPI(mux, &App{}, secret)

	// Bad JSON is rejected after auth, before any GCS call.
	for _, path := range []string{
		"/internal/registry/deleteRepository",
		"/internal/registry/deleteManifest",
		"/internal/registry/untag",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("not-json"))
		req.Header.Set("Authorization", "Bearer "+secret)
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "invalid character") {
			t.Errorf("%s: body leaked the parse error: %s", path, rec.Body.String())
		}
	}
}
