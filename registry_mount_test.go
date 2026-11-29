package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"cloud.google.com/go/storage"
)

// TestStartUploadDoesNotFetchMountOrigin guards the cross-repo mount path.
// A caller-supplied origin used to be fetched with http.Get and, on 200,
// stored as the blob. That is server-side request forgery: the host, and
// with "/", "?" or "#" the path, were chosen by the caller, and the default
// client followed redirects. Mount must only copy a blob already in this
// registry. When it is not local, the handler falls through to a normal
// upload session (OCI end-4a) and must not dial the origin.
func TestStartUploadDoesNotFetchMountOrigin(t *testing.T) {
	gcs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"error":{"code":404,"message":"Not Found"}}`)
	}))
	t.Cleanup(gcs.Close)
	// Point the GCS client at the fake. Read at NewClient; this test is not parallel.
	t.Setenv("STORAGE_EMULATOR_HOST", gcs.URL)

	client, err := storage.NewClient(t.Context())
	if err != nil {
		t.Fatalf("storage client: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	app := &App{Bucket: client.Bucket("registry-test")}

	const mount = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// Shapes that the old concatenation turned into a request to this listener:
	// host only, host plus path, query, fragment, and userinfo.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	host := "127.0.0.1:" + port

	var dialed atomic.Int32
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			c.Close()
		}
	}()

	origins := []string{
		host,
		host + "/latest/meta-data/",
		host + "?redirect=1",
		host + "#frag",
		"user:pass@" + host,
	}
	for _, origin := range origins {
		q := url.Values{}
		q.Set("mount", mount)
		q.Set("from", "other/repo")
		q.Set("origin", origin)
		req := httptest.NewRequest(http.MethodPost, "/v2/proj/app/blobs/uploads/?"+q.Encode(), nil)
		req = req.WithContext(t.Context())
		rec := httptest.NewRecorder()
		app.startUpload(rec, req, "proj/app")

		if rec.Code != http.StatusAccepted {
			t.Fatalf("origin %q: status = %d, want 202 Accepted (mount miss falls through to upload); body = %s", origin, rec.Code, rec.Body.String())
		}
		loc := rec.Header().Get("Location")
		if loc == "" || loc == "/v2/proj/app/blobs/"+mount {
			t.Fatalf("origin %q: location = %q, want a chunked upload URL", origin, loc)
		}
		if rec.Header().Get("Docker-Content-Digest") != "" {
			t.Fatalf("origin %q: stored a blob (Docker-Content-Digest set)", origin)
		}
	}

	ln.Close()
	<-accepted
	if n := dialed.Load(); n != 0 {
		t.Fatalf("startUpload dialed the caller-supplied mount origin %d times", n)
	}
}
