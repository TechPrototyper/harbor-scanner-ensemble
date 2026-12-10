// Command ensemble serves the Harbor Pluggable Scanner Adapter API backed
// by several scanning engines at once. It runs every configured engine in
// parallel and merges their findings into one deterministic report, so
// Harbor sees a single scanner while the gate covers the union of what
// all engines find.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/api"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/config"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/dbrefresh"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/merge"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/trivy"
)

// ensembleEnv is os.Getenv with one changed default: this binary exists to
// run several engines, so an unset SCANNER_ENGINES means both of them
// rather than the toolkit's single-engine default.
func ensembleEnv(key string) string {
	v := os.Getenv(key)
	if key == "SCANNER_ENGINES" && v == "" {
		return "grype,trivy"
	}
	return v
}

func main() {
	cfg, err := config.Load(ensembleEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel(cfg.LogLevel)}))
	logger.Info("starting", "addr", cfg.Addr, "grype", cfg.GrypePath, "log_level", cfg.LogLevel)
	for _, w := range cfg.Warnings {
		logger.Warn("config: " + w)
	}
	cfg = resolveDBUpdates(cfg, logger)

	// ctx ends at SIGINT/SIGTERM; it also ends the wait of queued scans and
	// stops the database refresher.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store := job.NewMemoryStore()
	runner := newGrypeRunner(cfg, logger)
	trivyDriver := newTrivyDriver(cfg)
	handler, err := newHandler(cfg, logger, store, runner, trivyDriver, 0, ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	if cfg.RefresherEnabled() {
		sched := newRefresher(cfg, logger, handler, runner, trivyDriver)
		go sched.Run(ctx)
	} else {
		logger.Info("database refresh is off (SCANNER_DB_REFRESH_INTERVAL is zero or negative); the databases stay as the pod start left them")
	}

	if cfg.JobTTL > 0 && cfg.CleanupInterval > 0 {
		go runCleanupTicker(cfg.CleanupInterval, func() int { return store.Cleanup(cfg.JobTTL) }, logger)
	}

	server := &http.Server{Addr: cfg.Addr, Handler: handler}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed; forcing close", "error", err.Error())
			_ = server.Close()
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error", err.Error())
			os.Exit(1)
		}
	}
	logger.Info("stopped")
}

// resolveDBUpdates settles the one combination of settings that cannot
// both be honoured: letting Grype update its database while it scans
// (SCANNER_GRYPE_DB_AUTO_UPDATE) and refreshing it from here. Grype has no
// lock; it replaces its database by deleting the old one and renaming the
// new one into place, so a scan that starts during an update of another
// scan finds "database does not exist". The refresher is the one that
// keeps scans out while it works, so it wins, and the operator is told.
// Rejecting the combination at startup would send a deployment that
// switched auto-update on to work around the five-day limit into a crash
// loop on upgrade, for a setting the refresher makes unnecessary.
func resolveDBUpdates(cfg config.Config, logger *slog.Logger) config.Config {
	if cfg.RefresherEnabled() && cfg.DBAutoUpdate {
		logger.Warn("SCANNER_GRYPE_DB_AUTO_UPDATE=true is ignored while the database refresher is on: "+
			"Grype's own update would replace the database under scans that are running, so scans run with the update off "+
			"and the refresher updates it between scans. Remove the setting, or set SCANNER_DB_REFRESH_INTERVAL=0 to go back to Grype's own update",
			"refresh_interval", cfg.DBRefreshInterval.String())
		cfg.DBAutoUpdate = false
	}
	return cfg
}

// newTrivyDriver builds the Trivy driver from the configuration: scans
// run without any database update (the refresher and the init containers
// provide the databases) and refuse a database older than SCANNER_DB_MAX_AGE.
func newTrivyDriver(cfg config.Config) *trivy.CLIDriver {
	return trivy.New(trivy.Options{
		Path:        cfg.TrivyPath,
		Timeout:     cfg.EngineTimeout,
		InsecureTLS: cfg.InsecureSkipTLS,
		UseHTTP:     cfg.UseHTTP,
		UpdateDB:    !cfg.TrivySkipDBUpdate,
		MaxDBAge:    cfg.DBMaxAge,
	})
}

// newRefresher builds the scheduler that refreshes the databases of the
// active engines. It holds the server's gate, so no scan runs while it
// works, and drops the server's cached engine info after each refresh so
// that /metadata reports the new database dates at once.
func newRefresher(cfg config.Config, logger *slog.Logger, srv *api.Server, runner *grype.CLIRunner, trivyDriver engine.Driver) *dbrefresh.Scheduler {
	var engines []engine.Named
	for _, name := range cfg.Engines {
		switch name {
		case "grype":
			engines = append(engines, engine.Named{Name: name, Driver: runner})
		case "trivy":
			engines = append(engines, engine.Named{Name: name, Driver: trivyDriver})
		}
	}
	return dbrefresh.New(dbrefresh.Options{
		Engines:        engines,
		Gate:           srv.Gate(),
		Interval:       cfg.DBRefreshInterval,
		RefreshTimeout: cfg.DBRefreshTimeout,
		GateWait:       cfg.DBRefreshWait,
		OnRefreshed:    func(string) { srv.InvalidateEngineInfo() },
		Logger:         logger,
	})
}

// newGrypeRunner builds the Grype driver from the configuration. It
// logs through logger, which is where a missing vulnerability database
// is reported.
func newGrypeRunner(cfg config.Config, logger *slog.Logger) *grype.CLIRunner {
	mapperOpts := grype.MapperOptions{PreferCVE: cfg.PreferCVE}
	return grype.NewCLIRunner(grype.CLIOptions{
		MapperOptions:   &mapperOpts,
		Path:            cfg.GrypePath,
		Timeout:         cfg.ScanTimeout,
		InsecureSkipTLS: cfg.InsecureSkipTLS,
		UseHTTP:         cfg.UseHTTP,
		DBAutoUpdate:    cfg.DBAutoUpdate,
		Logger:          logger,
	})
}

// newHandler assembles the adapter's HTTP handler. Both engines are
// registered; SCANNER_ENGINES selects which of them scan. With the default
// single "grype" engine the server keeps the legacy single-runner path
// (byte-identical reports, no provenance prefixes); with anything else it
// runs engine.RunAll and folds the results with merge.Merge.
//
// The vulnerability database dates in /metadata are not read here: the
// server asks the engines (Info) and refreshes the answer every
// infoTTL (0: the toolkit's default of ten minutes), so they follow a
// database that is replaced while the pod runs. Starting never depends on
// them: a missing or invalid database is a warning, not an error.
//
// base ends the wait of queued scans (the process context in main).
func newHandler(cfg config.Config, logger *slog.Logger, store job.Store, runner *grype.CLIRunner, trivyDriver engine.Driver, infoTTL time.Duration, base context.Context) (*api.Server, error) {
	registry := engine.NewRegistry()
	if err := registry.Register("grype", runner); err != nil {
		return nil, fmt.Errorf("register grype: %w", err)
	}
	if err := registry.Register("trivy", trivyDriver); err != nil {
		return nil, fmt.Errorf("register trivy: %w", err)
	}
	selected, err := registry.Select(cfg.Engines)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var engines []engine.Named
	if cfg.UseEnginePath() {
		engines = selected
	}

	scanner := harbor.Scanner{Name: "Grype", Vendor: "Anchore"}
	if len(engines) > 0 {
		scanner.Name = api.ScannerName(cfg.Engines)
		scanner.Vendor = "Anchore, Aqua Security"
	}
	if hasEngine(cfg.Engines, "grype") {
		version, dbBuilt, err := runner.Version(context.Background())
		switch {
		case err != nil:
			logger.Warn("grype version unavailable", "error", err.Error())
		case dbBuilt.IsZero():
			// the runner has already said why, with Grype's own message
			scanner.Version = version
			logger.Info("grype ready", "version", version)
		default:
			scanner.Version = version
			logger.Info("grype ready", "version", version, "db_built_at", dbBuilt.UTC().Format(time.RFC3339))
		}
	}

	return api.New(api.Options{
		Scanner:       scanner,
		RefreshAfter:  15,
		MapperOptions: grype.MapperOptions{PreferCVE: cfg.PreferCVE},
		Logger:        logger,
		Engines:       engines,
		EngineTimeout: cfg.EngineTimeout,
		EngineInfoTTL: infoTTL,
		AllowPartial:  cfg.AllowPartial,
		MergeOptions:  mergeOptions(cfg.ProvenancePrefix),
		MaxConcurrent: cfg.MaxConcurrent,
		QueueTimeout:  cfg.QueueTimeout,
		BaseContext:   base,
	}, store, runner), nil
}

// logLevel maps SCANNER_LOG_LEVEL (validated by config) to a slog level.
func logLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// hasEngine reports whether names contains name.
func hasEngine(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// mergeOptions returns the merge options for the multi-engine path.
func mergeOptions(provenancePrefix bool) merge.Options {
	opts := merge.NewOptions()
	opts.ProvenancePrefix = provenancePrefix
	return opts
}

// runCleanupTicker removes expired Finished/Failed jobs every interval.
func runCleanupTicker(interval time.Duration, cleanup func() int, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		if removed := cleanup(); removed > 0 {
			log.Info("cleaned up jobs", "removed", removed)
		}
	}
}
