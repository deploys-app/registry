package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"log/slog"
	"net/http"
	"os"
	"time"

	"cloud.google.com/go/storage"
	"github.com/acoshift/configfile"
	"github.com/acoshift/pgsql/pgctx"
	_ "github.com/lib/pq"
	"github.com/moonrhythm/cachestore"
	"github.com/moonrhythm/parapet"
	"github.com/moonrhythm/parapet/pkg/healthz"
	"github.com/moonrhythm/parapet/pkg/logger"
	"github.com/moonrhythm/parapet/pkg/prom"
)

var config = configfile.NewEnvReader()

var logLevel slog.LevelVar

func main() {
	ctx := context.Background()

	if l := config.String("log_level"); l != "" {
		if err := logLevel.UnmarshalText([]byte(l)); err != nil {
			slog.Error("invalid log_level", "value", l)
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: &logLevel,
	})))

	go cachestore.RunGCInterval(ctx, time.Hour)

	db, err := sql.Open("postgres", config.MustString("db_url"))
	if err != nil {
		slog.Error("open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()
	db.SetMaxIdleConns(10)
	db.SetMaxOpenConns(10)
	db.SetConnMaxLifetime(10 * time.Minute)

	storageClient, err := storage.NewClient(ctx)
	if err != nil {
		slog.Error("create storage client", "error", err)
		os.Exit(1)
	}
	defer storageClient.Close()

	bucket := storageClient.Bucket(config.MustString("bucket_name"))

	app := &App{
		Bucket:    bucket,
		CDNDomain: config.String("cdn_domain"),
	}

	internalSecret := config.String("internal_secret")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Deploys.app Registry Service"))
	})
	mux.Handle("/v2/", authMiddleware(http.HandlerFunc(app.registryHandler)))
	mux.HandleFunc("/_cdn/", app.cdnHandler)
	mountInternalAPI(mux, app, internalSecret)

	promAddr := config.StringDefault("prom_addr", ":9187")
	go func() {
		slog.Info("start prometheus", "addr", promAddr)
		if err := prom.Start(promAddr); err != nil {
			slog.Error("prometheus server", "error", err)
		}
	}()

	port := config.StringDefault("PORT", "8080")
	slog.Info("start registry", "addr", ":"+port)

	srv := parapet.NewBackend()
	srv.Addr = ":" + port
	srv.Use(healthz.New())
	srv.Use(logger.Stdout())
	srv.UseFunc(pgctx.Middleware(db))
	srv.Handler = mux

	if err := srv.ListenAndServe(); err != nil {
		slog.Error("listen and serve", "error", err)
		os.Exit(1)
	}
}

// mountInternalAPI registers /internal/* maintenance routes. An empty secret
// leaves them unregistered so a missing INTERNAL_SECRET cannot expose GC or
// GCS deletes.
func mountInternalAPI(mux *http.ServeMux, app *App, secret string) {
	if secret == "" {
		slog.Warn("internal API disabled", "reason", "empty INTERNAL_SECRET")
		return
	}
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if subtle.ConstantTimeCompare(
			[]byte(r.Header.Get("Authorization")),
			[]byte("Bearer "+secret),
		) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /internal/indexManifests", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if err := app.rebuildManifestBlobsIndex(r.Context()); err != nil {
			slog.Error("rebuildManifestBlobsIndex", "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /internal/runBlobGC", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if err := app.runBlobGC(r.Context()); err != nil {
			slog.Error("runBlobGC", "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /internal/calculateProjectStorage", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if err := app.calculateProjectStorage(r.Context()); err != nil {
			slog.Error("calculateProjectStorage", "error", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /internal/runAll", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		ctx := r.Context()
		for _, job := range []struct {
			name string
			fn   func(context.Context) error
		}{
			{"indexManifests", app.rebuildManifestBlobsIndex},
			{"runBlobGC", app.runBlobGC},
			{"calculateProjectStorage", app.calculateProjectStorage},
		} {
			if err := job.fn(ctx); err != nil {
				slog.Error(job.name, "error", err)
				http.Error(w, job.name+": "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	app.mountInternalGCS(mux, auth)
}
