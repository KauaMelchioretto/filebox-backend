// Command filebox runs the Filebox HTTP server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/compress"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/memstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/sqlite"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int64) (int64, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: want a non-negative integer, got %q", name, v)
	}
	return n, nil
}

func healthcheck() int {
	_, port, err := net.SplitHostPort(env("FILEBOX_ADDR", ":8080"))
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	addr := env("FILEBOX_ADDR", ":8080")
	dataDir := env("FILEBOX_DATA_DIR", "/data")
	maxUpload, err := envInt("FILEBOX_MAX_UPLOAD_BYTES", 5<<30)
	if err != nil {
		return err
	}
	minFree, err := envInt("FILEBOX_MIN_FREE_BYTES", 512<<20)
	if err != nil {
		return err
	}
	argonMem, err := envInt("FILEBOX_ARGON2_MEMORY_KIB", 65536)
	if err != nil {
		return err
	}
	var origins []string
	for _, o := range strings.Split(os.Getenv("FILEBOX_CORS_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	db, err := sqlite.Open(ctx, filepath.Join(dataDir, "filebox.db"))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	blobs, err := blobstore.New(filepath.Join(dataDir, "store"))
	if err != nil {
		return fmt.Errorf("open blob store: %w", err)
	}
	if err := blobs.CleanupTmp(); err != nil {
		log.Warn("cleanup tmp", "err", err)
	}

	clock := app.SystemClock{}
	sessions := memstore.NewSessionStore(clock, 2*time.Hour)
	tickets := memstore.NewTicketStore(clock)
	params := crypto.Argon2Params{MemoryKiB: uint32(argonMem), Time: 3, Threads: 2}
	limiter := crypto.WithLimiter(crypto.NewLimiter(2))
	users := sqlite.NewUserRepo(db)
	docsRepo := sqlite.NewDocumentRepo(db)

	limits := app.Limits{
		MaxUploadBytes:   maxUpload,
		MinFreeBytes:     uint64(minFree),
		ChunkSize:        8 << 20,
		UploadTTL:        30 * time.Minute,
		MaxUploadsUser:   2,
		MaxUploadsGlobal: 4,
		TicketTTL:        60 * time.Second,
	}
	auth := &app.AuthService{
		Users:    users,
		Hasher:   crypto.NewPasswordHasher(params, limiter),
		Keys:     crypto.NewKeyManager(params, limiter),
		Sessions: sessions,
		Clock:    clock,
		Config: app.AuthConfig{
			SessionMaxAge: 24 * time.Hour,
			MaxFailures:   5,
			LockoutBase:   time.Minute,
			LockoutMax:    15 * time.Minute,
		},
	}
	docs := &app.DocumentService{
		Docs:       docsRepo,
		Blobs:      blobs,
		Sealer:     crypto.NewSealer(),
		Compressor: compress.New(compress.Options{Level: "default", Concurrency: 2}),
		Tickets:    tickets,
		Clock:      clock,
		Limits:     limits,
	}
	uploads := &app.UploadService{Documents: docs, Clock: clock, Limits: limits}

	handler := httpapi.NewHandler(httpapi.Deps{
		Auth: auth, Docs: docs, Uploads: uploads,
		Ready:       docsRepo.Ping,
		CORSOrigins: origins,
		Logger:      log,
	})
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sessions.Sweep()
				tickets.Sweep()
				uploads.Sweep()
			}
		}
	}()

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", addr, "data_dir", dataDir)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
