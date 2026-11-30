package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/acoshift/pgsql/pgctx"
)

func TestRegistryUploadErrorHidesCause(t *testing.T) {
	const leak = "dial tcp 10.1.2.3:443: bucket proj-secret unavailable"
	rec := httptest.NewRecorder()
	registryUploadError(rec, errors.New(leak))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "proj-secret") || strings.Contains(body, "10.1.2.3") {
		t.Fatalf("body leaked: %s", body)
	}
	if !strings.Contains(body, "INTERNAL") || !strings.Contains(body, publicServerError) {
		t.Fatalf("body = %s", body)
	}
}

func TestRegistryUploadErrorKeepsDigestMismatch(t *testing.T) {
	rec := httptest.NewRecorder()
	registryUploadError(rec, errDigestMismatch)
	body := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(body, "DIGEST_INVALID") || !strings.Contains(body, "provided digest did not match") {
		t.Fatalf("status = %d, body = %s", rec.Code, body)
	}
}

func TestRegistryClientErrorKeepsMessage(t *testing.T) {
	rec := httptest.NewRecorder()
	registryError(rec, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
	body := rec.Body.String()
	if rec.Code != http.StatusNotFound || !strings.Contains(body, "blob unknown to registry") {
		t.Fatalf("status = %d, body = %s", rec.Code, body)
	}
}

func TestCDNHandlerHidesStorageError(t *testing.T) {
	const leak = "gs://private-bucket unavailable"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, leak, http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.URL)

	client, err := storage.NewClient(t.Context())
	if err != nil {
		t.Fatalf("storage client: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	app := &App{Bucket: client.Bucket("registry-test")}
	req := httptest.NewRequest(http.MethodGet, "/_cdn/proj/app/blobs/"+emptyBlobDigest, nil)
	rec := httptest.NewRecorder()
	app.cdnHandler(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, body)
	}
	if strings.Contains(body, "private-bucket") || !strings.Contains(body, publicServerError) {
		t.Fatalf("body = %s", body)
	}
}

func TestCDNHandlerReadErrorOmitsBlobLength(t *testing.T) {
	const leak = "media-read-failed-secret"
	const blobSize = "999999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/storage/v1/") || r.URL.Query().Get("alt") == "json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"bucket":"registry-test","name":"proj/app/blobs/`+emptyBlobDigest+`","size":"`+blobSize+`"}`)
			return
		}
		http.Error(w, leak, http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.URL)

	client, err := storage.NewClient(t.Context())
	if err != nil {
		t.Fatalf("storage client: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	app := &App{Bucket: client.Bucket("registry-test")}
	req := httptest.NewRequest(http.MethodGet, "/_cdn/proj/app/blobs/"+emptyBlobDigest, nil)
	rec := httptest.NewRecorder()
	app.cdnHandler(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusInternalServerError || strings.Contains(body, leak) || !strings.Contains(body, publicServerError) {
		t.Fatalf("status = %d, body = %s", rec.Code, body)
	}
	if rec.Header().Get("Content-Length") == blobSize {
		t.Fatalf("error response kept blob content length %s", blobSize)
	}
}

func TestInternalJobHidesServerError(t *testing.T) {
	const secret = "test-internal-secret"
	const leak = "password=supersecret host=10.9.9.9"
	db := openFailDB(t, leak)

	mux := http.NewServeMux()
	mountInternalAPI(mux, &App{}, secret)

	req := httptest.NewRequest(http.MethodPost, "/internal/runBlobGC", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	req = req.WithContext(pgctx.NewContext(req.Context(), db))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	body := rec.Body.String()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, body)
	}
	if strings.Contains(body, "supersecret") || strings.Contains(body, "10.9.9.9") || !strings.Contains(body, publicServerError) {
		t.Fatalf("body = %s", body)
	}
}

const failDBDriverName = "faildb"

func init() {
	sql.Register(failDBDriverName, failDriver{})
}

type failDriver struct{}

func (failDriver) Open(name string) (driver.Conn, error) {
	return failConn{msg: name}, nil
}

type failConn struct {
	msg string
}

func (c failConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New(c.msg)
}

func (c failConn) Close() error { return nil }

func (c failConn) Begin() (driver.Tx, error) {
	return nil, errors.New(c.msg)
}

func (c failConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, errors.New(c.msg)
}

func openFailDB(t *testing.T, msg string) *sql.DB {
	t.Helper()
	db, err := sql.Open(failDBDriverName, msg)
	if err != nil {
		t.Fatalf("open fail db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
