// Command filebox runs the Filebox HTTP server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/blobstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/compress"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/conversion"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/crypto"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/httpapi"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/memstore"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/ratelimit"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/sqlite"
	"github.com/KauaMelchioretto/filebox-backend/internal/adapter/totp"
	"github.com/KauaMelchioretto/filebox-backend/internal/app"
	"github.com/KauaMelchioretto/filebox-backend/internal/domain"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "convert" {
		os.Exit(conversion.RunCodec(os.Args[2], os.Stdin, os.Stdout))
	}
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

// envUint32 is envInt limited to the uint32 range. A larger value is an error instead of
// being truncated (FILEBOX_ARGON2_MEMORY_KIB=4294967296 used to wrap to 0, which Argon2Params
// then raised to the 8 KiB minimum: a silently weak password hash).
func envUint32(name string, def uint32) (uint32, error) {
	n, err := envInt(name, int64(def))
	if err != nil {
		return 0, err
	}
	if n > math.MaxUint32 {
		return 0, fmt.Errorf("%s: want at most %d, got %d", name, uint64(math.MaxUint32), n)
	}
	return uint32(n), nil
}

// rateLimitConfig reads the FILEBOX_RATE_LIMIT_* and FILEBOX_TRUSTED_PROXIES settings.
func rateLimitConfig() (ratelimit.Config, error) {
	rps, err := envInt("FILEBOX_RATE_LIMIT_RPS", 10)
	if err != nil {
		return ratelimit.Config{}, err
	}
	burst, err := envInt("FILEBOX_RATE_LIMIT_BURST", 40)
	if err != nil {
		return ratelimit.Config{}, err
	}
	authPerMin, err := envInt("FILEBOX_AUTH_RATE_LIMIT_PER_MIN", 10)
	if err != nil {
		return ratelimit.Config{}, err
	}
	authBurst, err := envInt("FILEBOX_AUTH_RATE_LIMIT_BURST", 5)
	if err != nil {
		return ratelimit.Config{}, err
	}
	var proxies []netip.Prefix
	for _, p := range strings.Split(env("FILEBOX_TRUSTED_PROXIES", "127.0.0.1/32,::1/128"), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return ratelimit.Config{}, fmt.Errorf("FILEBOX_TRUSTED_PROXIES: %w", err)
		}
		proxies = append(proxies, prefix)
	}
	return ratelimit.Config{
		Rate:           float64(rps),
		Burst:          int(min(burst, 1<<31-1)),
		AuthRate:       float64(authPerMin) / 60,
		AuthBurst:      int(min(authBurst, 1<<31-1)),
		TrustedProxies: proxies,
		Now:            time.Now,
	}, nil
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
	argonMem, err := envUint32("FILEBOX_ARGON2_MEMORY_KIB", 65536)
	if err != nil {
		return err
	}
	var origins []string
	for _, o := range strings.Split(os.Getenv("FILEBOX_CORS_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}

	registration, err := app.ParseRegistrationMode(env("FILEBOX_REGISTRATION", string(app.RegistrationInvite)))
	if err != nil {
		return err
	}
	defaultMaxDocs, err := envInt("FILEBOX_DEFAULT_MAX_DOCUMENTS", 10)
	if err != nil {
		return err
	}
	rl, err := rateLimitConfig()
	if err != nil {
		return err
	}
	mfaCfg, err := mfaConfigFromEnv()
	if err != nil {
		return err
	}
	adminNick, adminPassword := os.Getenv("FILEBOX_ADMIN_NICKNAME"), os.Getenv("FILEBOX_ADMIN_PASSWORD")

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
	challenges := memstore.NewChallengeStore(clock, memstore.ChallengeConfig{})
	enrollments := memstore.NewEnrollmentStore(clock, memstore.EnrollmentConfig{})
	params := crypto.Argon2Params{MemoryKiB: argonMem, Time: 3, Threads: 2}
	limiter := crypto.WithLimiter(crypto.NewLimiter(2))
	users := sqlite.NewUserRepo(db)
	docsRepo := sqlite.NewDocumentRepo(db)
	factors := sqlite.NewMFARepo(db)

	limits := app.Limits{
		MaxUploadBytes:      maxUpload,
		MinFreeBytes:        uint64(minFree),
		ChunkSize:           8 << 20,
		UploadTTL:           30 * time.Minute,
		MaxUploadsUser:      2,
		MaxUploadsGlobal:    4,
		TicketTTL:           60 * time.Second,
		DefaultMaxDocuments: int(min(defaultMaxDocs, 1<<31-1)),
	}
	docs := &app.DocumentService{
		Docs:       docsRepo,
		Blobs:      blobs,
		Sealer:     crypto.NewSealer(),
		Compressor: compress.New(compress.Options{Level: "default", Concurrency: 2}),
		Tickets:    tickets,
		Clock:      clock,
		Limits:     limits,
		Users:      users,
	}
	uploads := &app.UploadService{Documents: docs, Clock: clock, Limits: limits}
	// Everything that changes the state of an account must share these two.
	locks := &app.AccountLocks{}
	revoker := &app.Revoker{Sessions: sessions, Challenges: challenges, Enrollments: enrollments, Tickets: tickets, Uploads: uploads}
	auth := &app.AuthService{
		Users:    users,
		Hasher:   crypto.NewPasswordHasher(params, limiter),
		Keys:     crypto.NewKeyManager(params, limiter),
		Sessions: sessions,
		Clock:    clock,
		Config: app.AuthConfig{
			Registration:  registration,
			SessionMaxAge: 24 * time.Hour,
			MaxFailures:   5,
			LockoutBase:   time.Minute,
			LockoutMax:    15 * time.Minute,

			MFAEnrollment:   mfaCfg.enrollment,
			MFAReminders:    mfaCfg.reminders,
			MFARequireAdmin: mfaCfg.requireAdmin,
		},
		MFA:         factors,
		Sealer:      crypto.NewMFASealer(mfaCfg.keys),
		TOTP:        totp.New(),
		Challenges:  challenges,
		Enrollments: enrollments,
		Locks:       locks,
		Revoker:     revoker,
	}
	office := strings.TrimSuffix(os.Getenv("FILEBOX_GOTENBERG_URL"), "/")
	switch office {
	case "", "http://gotenberg:3000", "http://127.0.0.1:3000", "http://localhost:3000":
	default:
		return errors.New("FILEBOX_GOTENBERG_URL must point to the local Gotenberg service on port 3000")
	}
	conversions := app.NewConversionService(docs, sqlite.NewConversionRepo(db), sessions, conversion.Engine{OfficeURL: office})
	if err := conversions.Recover(ctx); err != nil {
		return fmt.Errorf("recover conversions: %w", err)
	}
	accounts := sqlite.NewAccountRepo(db)
	cleaner := app.NewCleaner(accounts, blobs, clock, log)
	cleaner.InUse, conversions.OnDone = conversions.Writing, cleaner.Wake
	admin := &app.AdminService{
		Users: users, Invites: sqlite.NewInviteRepo(db), Docs: docsRepo, Clock: clock,
		Authorizer: auth, MFA: factors,
		Accounts: accounts, Locks: locks, Revoker: revoker, Tickets: tickets, Cleaner: cleaner,
		EnvAdmin: adminNick,
	}

	// Before EnsureAdmin, so that an administrator created by this start is a new account too.
	if started, err := applyMFAPolicy(ctx, mfaCfg, factors, users, clock.Now()); err != nil {
		return err
	} else if started {
		log.Info("second factor is now required for new accounts")
	}
	// A key problem affects only the accounts with a factor, which stay closed until it is
	// fixed; the others keep working.
	resealed, err := auth.ResealFactors(ctx)
	if err != nil {
		log.Warn("second factors cannot be used with the configured keys", "err", err)
	}
	if resealed > 0 {
		log.Info("second factors sealed with the current key", "count", resealed)
	}

	switch {
	case adminNick != "" && adminPassword != "":
		err := auth.EnsureAdmin(ctx, adminNick, adminPassword)
		switch {
		case errors.Is(err, domain.ErrAccountInactive), errors.Is(err, domain.ErrAccountDeleting):
			log.Warn("the configured admin account is not active and was left as it is", "nickname", adminNick, "err", err)
		case err != nil:
			return fmt.Errorf("ensure admin %q: %w", adminNick, err)
		default:
			log.Info("admin account ready", "nickname", adminNick)
		}
	case adminNick != "" || adminPassword != "":
		log.Warn("set both FILEBOX_ADMIN_NICKNAME and FILEBOX_ADMIN_PASSWORD to bootstrap an admin")
	}
	if registration == app.RegistrationInvite && (adminNick == "" || adminPassword == "") {
		log.Warn("registration is invite-only and no admin is configured: only an existing admin can create invites")
	}

	rateLimiter := ratelimit.New(rl)
	handler := httpapi.NewHandler(httpapi.Deps{
		Auth: auth, Docs: docs, Uploads: uploads, Admin: admin, Conversions: conversions,
		Ready:       docsRepo.Ping,
		CORSOrigins: origins,
		RateLimit:   rateLimiter.Middleware,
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
				challenges.Sweep()
				enrollments.Sweep()
				uploads.Sweep()
				rateLimiter.Sweep()
			}
		}
	}()

	errc := make(chan error, 1)
	workerDone := make(chan struct{})
	var workerErr error
	go func() {
		defer close(workerDone)
		if err := conversions.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("conversion worker failed", "err", err)
			workerErr = fmt.Errorf("conversion worker: %w", err)
			stop()
		}
	}()
	cleanerDone := make(chan struct{})
	go func() {
		defer close(cleanerDone)
		cleaner.Run(ctx)
	}()
	defer func() {
		stop()
		<-workerDone
		<-cleanerDone
	}()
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
	stop()
	<-workerDone
	// Falha do worker encerra o processo com erro para o supervisor religar.
	return workerErr
}
