package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/acoshift/pgsql/pgctx"
)

func TestParseSHA256Digest(t *testing.T) {
	const hexDigits = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	canon := "sha256:" + hexDigits
	got, err := parseSHA256Digest("SHA256:" + strings.ToUpper(hexDigits))
	if err != nil {
		t.Fatalf("uppercase digest: %v", err)
	}
	if got != canon {
		t.Fatalf("canonical = %s, want %s", got, canon)
	}

	for _, bad := range []string{
		"",
		"sha256",
		"sha256:",
		"sha256:abc",
		"sha256:" + hexDigits + "aa",
		"sha256:" + strings.Repeat("g", 64),
		"sha512:" + hexDigits,
	} {
		if _, err := parseSHA256Digest(bad); !errors.Is(err, errDigestMismatch) {
			t.Errorf("parse %q error = %v, want digest mismatch", bad, err)
		}
	}
}

func TestSHA256DigestKnownAnswer(t *testing.T) {
	sum, n, err := sha256Digest(strings.NewReader("abc"))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if n != 3 {
		t.Fatalf("length = %d, want 3", n)
	}
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if sum != want {
		t.Fatalf("digest = %s, want %s", sum, want)
	}

	empty, n, err := sha256Digest(strings.NewReader(""))
	if err != nil {
		t.Fatalf("empty hash: %v", err)
	}
	if n != 0 || empty != emptyBlobDigest {
		t.Fatalf("empty digest = %s (%d bytes), want %s", empty, n, emptyBlobDigest)
	}
	emptySum := sha256.Sum256(nil)
	if sha256Hex(emptySum[:]) != emptyBlobDigest {
		t.Fatal("emptyBlobDigest is not sha256 of the empty input")
	}
}

func TestManifestTag(t *testing.T) {
	const computed = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	tag, err := manifestTag("v1.2.3", computed)
	if err != nil || tag != "v1.2.3" {
		t.Fatalf("tag reference = %q, %v; want the tag", tag, err)
	}

	tag, err = manifestTag(computed, computed)
	if err != nil || tag != "" {
		t.Fatalf("exact digest = %q, %v; want no tag", tag, err)
	}

	tag, err = manifestTag(strings.ToUpper(computed), computed)
	if err != nil || tag != "" {
		t.Fatalf("uppercase digest = %q, %v; want no tag", tag, err)
	}

	wrong := "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if _, err := manifestTag(wrong, computed); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("wrong digest error = %v, want mismatch", err)
	}
	if _, err := manifestTag("sha512:abcd", computed); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("sha512 reference error = %v, want mismatch", err)
	}
}

func TestPutManifestRejectsDigestMismatch(t *testing.T) {
	body := []byte(`{"schemaVersion":2}`)
	wrong := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	req := httptest.NewRequest(http.MethodPut, "/v2/proj/app/manifests/"+wrong, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	rec := httptest.NewRecorder()

	// Nil bucket: a mismatch must be rejected before any storage call.
	(&App{}).putManifest(rec, req, "proj/app", wrong)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "DIGEST_INVALID") {
		t.Fatalf("body = %s, want DIGEST_INVALID", rec.Body.String())
	}
}

func TestMonolithicUploadRejectsMalformedDigest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?digest=sha256:abc", strings.NewReader("nope"))
	rec := httptest.NewRecorder()
	(&App{}).startUpload(rec, req, "proj/app")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DIGEST_INVALID") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestPutUploadRejectsBadDigestBeforeStorage(t *testing.T) {
	q := url.Values{}
	q.Set("state", `{"s":0,"p":0}`)
	q.Set("digest", "sha256:"+strings.Repeat("ab", 32))
	req := httptest.NewRequest(http.MethodPut, "/v2/proj/app/blobs/uploads/uuid?"+q.Encode(), nil)
	rec := httptest.NewRecorder()
	(&App{}).putUpload(rec, req, "proj/app", "uuid")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DIGEST_INVALID") {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestPutUploadNegativePartCountDoesNotPanic(t *testing.T) {
	q := url.Values{}
	q.Set("state", `{"s":0,"p":-1}`)
	q.Set("digest", emptyBlobDigest)
	req := httptest.NewRequest(http.MethodPut, "/v2/proj/app/blobs/uploads/uuid?"+q.Encode(), nil)
	rec := httptest.NewRecorder()
	(&App{}).putUpload(rec, req, "proj/app", "uuid")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestMonolithicUploadRejectsMismatchedBody(t *testing.T) {
	hits, app := fakeRegistryBucket(t)
	const want = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?digest="+want, strings.NewReader("abc"))
	log := withBlobInsertDB(req, t, nil)
	rec := httptest.NewRecorder()
	app.startUpload(rec, req, "proj/app")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DIGEST_INVALID") {
		t.Fatalf("status = %d, body = %s\nhits:\n%s", rec.Code, rec.Body.String(), strings.Join(hits(), "\n"))
	}
	for _, hit := range hits() {
		if strings.Contains(hit, "rewriteTo") {
			t.Fatalf("mismatched upload published a blob: %s\nhits:\n%s", hit, strings.Join(hits(), "\n"))
		}
	}
	if n := log.len(); n != 0 {
		t.Fatalf("blob inserts = %d, want 0 for a rejected body", n)
	}
}

func TestMonolithicUploadPublishesMatchingBody(t *testing.T) {
	hits, app := fakeRegistryBucket(t)
	const body = "abc"
	const digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?digest="+digest, strings.NewReader(body))
	log := withBlobInsertDB(req, t, nil)
	rec := httptest.NewRecorder()
	app.startUpload(rec, req, "proj/app")
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s\nhits:\n%s", rec.Code, rec.Body.String(), strings.Join(hits(), "\n"))
	}
	if got := rec.Header().Get("Docker-Content-Digest"); got != digest {
		t.Fatalf("Docker-Content-Digest = %s", got)
	}
	var published bool
	for _, hit := range hits() {
		if strings.Contains(hit, "rewriteTo") && strings.Contains(hit, "blobs") && strings.Contains(hit, "ba7816bf") {
			published = true
		}
	}
	if !published {
		t.Fatalf("matching upload did not publish the digest key\nhits:\n%s", strings.Join(hits(), "\n"))
	}
	log.requireInsert(t, "proj/app", digest, int64(len(body)))
}

func TestMonolithicUploadInsertFailureDoesNotReturnCreated(t *testing.T) {
	hits, app := fakeRegistryBucket(t)
	const body = "abc"
	const digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?digest="+digest, strings.NewReader(body))
	withBlobInsertDB(req, t, errors.New("db down"))
	rec := httptest.NewRecorder()
	app.startUpload(rec, req, "proj/app")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "INTERNAL") || !strings.Contains(rec.Body.String(), "internal error") || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("status = %d, body = %s\nhits:\n%s", rec.Code, rec.Body.String(), strings.Join(hits(), "\n"))
	}
	if rec.Header().Get("Docker-Content-Digest") != "" {
		t.Fatalf("digest header set on failed insert: %s", rec.Header().Get("Docker-Content-Digest"))
	}
}

func TestMonolithicUploadEmptyExistingBlobSkipsInsert(t *testing.T) {
	_, app := fakeRegistryBucket(t)
	const body = "abc"
	const digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	ctx := t.Context()
	wc := app.Bucket.Object("proj/app/blobs/" + digest).NewWriter(ctx)
	if _, err := io.WriteString(wc, body); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?digest="+digest, strings.NewReader(""))
	log := withBlobInsertDB(req, t, nil)
	rec := httptest.NewRecorder()
	app.startUpload(rec, req, "proj/app")
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if n := log.len(); n != 0 {
		t.Fatalf("blob inserts = %d, want 0 when the stored blob is acknowledged with an empty body", n)
	}
}

func TestComposePartsPublishesOnlyMatchingDigest(t *testing.T) {
	hits, app := fakeRegistryBucket(t)
	ctx := t.Context()
	const body = "abc"
	const digest = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	wc := app.Bucket.Object("_uploads/ref/1").NewWriter(ctx)
	if _, err := io.WriteString(wc, body); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}

	wrong := "sha256:" + strings.Repeat("ab", 32)
	if _, err := app.composeParts(ctx, "ref", 1, "proj/app", wrong); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("wrong digest: %v\nhits:\n%s", err, strings.Join(hits(), "\n"))
	}
	for _, hit := range hits() {
		if strings.Contains(hit, "rewriteTo") && strings.Contains(hit, wrong[7:]) {
			t.Fatalf("mismatched compose published %s\nhits:\n%s", wrong, strings.Join(hits(), "\n"))
		}
	}

	n, err := app.composeParts(ctx, "ref", 1, "proj/app", digest)
	if err != nil {
		t.Fatalf("matching compose: %v\nhits:\n%s", err, strings.Join(hits(), "\n"))
	}
	if n != int64(len(body)) {
		t.Fatalf("size = %d, want %d", n, len(body))
	}
	var published bool
	for _, hit := range hits() {
		if strings.Contains(hit, "rewriteTo") && strings.Contains(hit, "ba7816bf") {
			published = true
		}
	}
	if !published {
		t.Fatalf("matching compose did not publish\nhits:\n%s", strings.Join(hits(), "\n"))
	}
}

// fakeRegistryBucket is a stand-in for the GCS JSON API that records object
// writes. Attrs on a missing object is a 404. Uploads land only where the
// caller asks; rewriteTo is the publish step.
func fakeRegistryBucket(t *testing.T) (func() []string, *App) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	objects := map[string][]byte{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()

		if strings.Contains(r.URL.RawQuery, "uploadType=multipart") || strings.HasPrefix(r.URL.Path, "/upload-session") {
			name := r.URL.Query().Get("name")
			body, err := readUploadBody(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			objects[name] = body
			mu.Unlock()
			writeJSON(w, map[string]any{
				"bucket": "registry-test",
				"name":   name,
				"size":   strconv.Itoa(len(body)),
			})
			return
		}
		if strings.Contains(r.URL.RawQuery, "uploadType=resumable") {
			name := r.URL.Query().Get("name")
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", srv.URL+"/upload-session?name="+url.QueryEscape(name))
			w.WriteHeader(http.StatusOK)
			return
		}
		if src, dst, ok := splitRewrite(r.URL.Path); ok {
			_, _ = io.Copy(io.Discard, r.Body)
			mu.Lock()
			body, found := objects[src]
			if found {
				objects[dst] = append([]byte(nil), body...)
			}
			mu.Unlock()
			if !found {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"Not Found"}}`)
				return
			}
			writeJSON(w, map[string]any{
				"done": true,
				"resource": map[string]any{
					"bucket": "registry-test",
					"name":   dst,
					"size":   strconv.Itoa(len(body)),
				},
			})
			return
		}
		if name, ok := xmlObject(r.URL.Path); ok && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			mu.Lock()
			body, found := objects[name]
			mu.Unlock()
			if !found {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write(body)
			return
		}
		name := objectName(r.URL.Path)
		if r.Method == http.MethodDelete {
			_, _ = io.Copy(io.Discard, r.Body)
			mu.Lock()
			delete(objects, name)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			mu.Lock()
			body, found := objects[name]
			mu.Unlock()
			if !found {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"Not Found"}}`)
				return
			}
			if r.URL.Query().Get("alt") == "media" {
				_, _ = w.Write(body)
				return
			}
			writeJSON(w, map[string]any{
				"bucket": "registry-test",
				"name":   name,
				"size":   strconv.Itoa(len(body)),
			})
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, "unhandled "+r.Method+" "+r.URL.RequestURI(), http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", srv.URL)

	client, err := storage.NewClient(t.Context())
	if err != nil {
		t.Fatalf("storage client: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	app := &App{Bucket: client.Bucket("registry-test")}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(hits))
		copy(out, hits)
		return out
	}, app
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func readUploadBody(r *http.Request) ([]byte, error) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return io.ReadAll(r.Body)
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	var media []byte
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return media, nil
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		if part.Header.Get("Content-Type") != "application/json" {
			media = b
		}
	}
}

func xmlObject(path string) (string, bool) {
	path = strings.TrimPrefix(path, "/")
	bucket, object, ok := strings.Cut(path, "/")
	if !ok || bucket == "" || object == "" || bucket == "storage" || bucket == "upload" {
		return "", false
	}
	name, err := url.PathUnescape(object)
	if err != nil {
		return "", false
	}
	return name, true
}

func objectName(path string) string {
	const mark = "/o/"
	i := strings.LastIndex(path, mark)
	if i < 0 {
		return ""
	}
	name, err := url.PathUnescape(path[i+len(mark):])
	if err != nil {
		return path[i+len(mark):]
	}
	return name
}

func splitRewrite(path string) (src, dst string, ok bool) {
	const mid = "/rewriteTo/b/"
	i := strings.Index(path, mid)
	if i < 0 {
		return "", "", false
	}
	right := path[i+len(mid):]
	o := strings.Index(right, "/o/")
	if o < 0 {
		return "", "", false
	}
	dst, err := url.PathUnescape(right[o+len("/o/"):])
	if err != nil {
		return "", "", false
	}
	return objectName(path[:i]), dst, true
}

const blobInsertDriverName = "blobinsert"

func init() {
	sql.Register(blobInsertDriverName, blobInsertDriver{})
}

type blobInsertLog struct {
	mu      sync.Mutex
	queries []string
	args    [][]any
	fail    error
}

func (l *blobInsertLog) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.args)
}

func (l *blobInsertLog) requireInsert(t *testing.T, repo, digest string, size int64) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.args) != 1 {
		t.Fatalf("blob inserts = %d, want 1; queries = %v", len(l.args), l.queries)
	}
	q := l.queries[0]
	if !strings.Contains(q, "insert into blobs") || !strings.Contains(q, "on conflict do nothing") {
		t.Fatalf("query = %s", q)
	}
	got := l.args[0]
	if len(got) != 3 || got[0] != repo || got[1] != digest || got[2] != size {
		t.Fatalf("args = %#v, want (%s, %s, %d)", got, repo, digest, size)
	}
}

var blobInsertLogs sync.Map

func withBlobInsertDB(req *http.Request, t *testing.T, fail error) *blobInsertLog {
	t.Helper()
	log := &blobInsertLog{fail: fail}
	blobInsertLogs.Store(t.Name(), log)
	t.Cleanup(func() { blobInsertLogs.Delete(t.Name()) })
	db, err := sql.Open(blobInsertDriverName, t.Name())
	if err != nil {
		t.Fatalf("open blob insert db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	*req = *req.WithContext(pgctx.NewContext(req.Context(), db))
	return log
}

type blobInsertDriver struct{}

func (blobInsertDriver) Open(name string) (driver.Conn, error) {
	return &blobInsertConn{name: name}, nil
}

type blobInsertConn struct {
	name string
}

func (c *blobInsertConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("blob insert driver does not prepare")
}

func (c *blobInsertConn) Close() error { return nil }

func (c *blobInsertConn) Begin() (driver.Tx, error) {
	return nil, errors.New("blob insert driver does not begin")
}

func (c *blobInsertConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	v, ok := blobInsertLogs.Load(c.name)
	if !ok {
		return nil, fmt.Errorf("no blob insert log for %s", c.name)
	}
	log := v.(*blobInsertLog)
	if log.fail != nil {
		return nil, log.fail
	}
	vals := make([]any, len(args))
	for i, arg := range args {
		vals[i] = arg.Value
	}
	log.mu.Lock()
	log.queries = append(log.queries, query)
	log.args = append(log.args, vals)
	log.mu.Unlock()
	return driver.RowsAffected(1), nil
}

func TestComposeAndWriteRejectBeforeStorage(t *testing.T) {
	app := &App{}
	ctx := t.Context()
	wrong := "sha256:" + strings.Repeat("ab", 32)

	if _, err := app.composeParts(ctx, "ref", 0, "proj/app", wrong); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("empty blob with wrong digest: %v", err)
	}
	if _, err := app.composeParts(ctx, "ref", -1, "proj/app", emptyBlobDigest); err == nil || errors.Is(err, errDigestMismatch) {
		t.Fatalf("negative part count: %v", err)
	}
	if _, err := app.writeBlob(ctx, "proj/app", "sha256:nope", strings.NewReader("x")); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("writeBlob malformed digest: %v", err)
	}
}
