package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/config"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
)

// This binary exists to run several engines. An operator who deploys it
// without setting SCANNER_ENGINES must get the ensemble, not the
// toolkit's single-engine default.
func TestDefaultsToBothEngines(t *testing.T) {
	t.Setenv("SCANNER_ENGINES", "")
	cfg, err := config.Load(ensembleEnv)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Engines, ","); got != "grype,trivy" {
		t.Fatalf("default engines = %q, want grype,trivy", got)
	}
	if !cfg.UseEnginePath() {
		t.Error("the ensemble must always take the multi-engine path")
	}
}

func TestExplicitEnginesWin(t *testing.T) {
	t.Setenv("SCANNER_ENGINES", "trivy")
	cfg, err := config.Load(ensembleEnv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Engines, ",") != "trivy" {
		t.Fatalf("explicit configuration must win, got %v", cfg.Engines)
	}
	if !cfg.UseEnginePath() {
		t.Error("a single non-grype engine must still use the engine path")
	}
}

func TestOtherKeysUntouched(t *testing.T) {
	t.Setenv("SCANNER_LOG_LEVEL", "debug")
	if ensembleEnv("SCANNER_LOG_LEVEL") != "debug" {
		t.Error("ensembleEnv must pass every other key through unchanged")
	}
	if ensembleEnv("SCANNER_API_ADDR") != os.Getenv("SCANNER_API_ADDR") {
		t.Error("unset keys must stay unset")
	}
}

// ── wiring of the vulnerability database dates ───────────────────────

const (
	realGrypeVersion = `{"application":"grype","version":"0.122.1","supportedDbSchema":6}`
	grypeDBValid     = `{"schemaVersion":"v6.1.10","built":"2026-12-10T06:26:23Z","path":"/cache/6/vulnerability.db","valid":true}`
	// what grype db status prints, with exit code 1, when there is no database
	grypeDBMissing = `{"schemaVersion":"","path":"/.cache/grype/db/6/vulnerability.db","valid":false,"error":"database does not exist"}`
)

// grypeExec stands in for the grype binary.
type grypeExec struct {
	mu     sync.Mutex
	dbJSON string
	dbErr  error
}

func (g *grypeExec) set(db string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dbJSON, g.dbErr = db, err
}

func (g *grypeExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	if len(args) > 0 && args[0] == "version" {
		return []byte(realGrypeVersion), nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return []byte(g.dbJSON), g.dbErr
}

// trivyStub is a Trivy driver with a database date.
type trivyStub struct{ db string }

func (s trivyStub) Info(context.Context) (engine.Info, error) {
	return engine.Info{Name: "trivy", Version: "0.77.0", DB: s.db}, nil
}
func (s trivyStub) Scan(context.Context, engine.Target) ([]harbor.VulnerabilityItem, error) {
	return nil, nil
}

func testConfig(t *testing.T, engines string) config.Config {
	t.Helper()
	t.Setenv("SCANNER_ENGINES", engines)
	cfg, err := config.Load(ensembleEnv)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func metadata(t *testing.T, h http.Handler) harbor.ScannerAdapterMetadata {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/metadata", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("metadata = %d", rr.Code)
	}
	var md harbor.ScannerAdapterMetadata
	if err := json.Unmarshal(rr.Body.Bytes(), &md); err != nil {
		t.Fatal(err)
	}
	return md
}

func testHandler(t *testing.T, cfg config.Config, g *grypeExec, trivyDB string, ttl time.Duration) (http.Handler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	runner := newGrypeRunner(cfg, logger)
	runner.Exec = g
	h, err := newHandler(cfg, logger, job.NewMemoryStore(), runner, trivyStub{db: trivyDB}, ttl, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return h, &logs
}

// Grype's database date used to be read once at startup from a field
// `grype version` does not have, so the ensemble never reported it. Now
// both engines' dates are in /metadata, and Harbor's property carries the
// older of the two.
func TestMetadataReportsGrypeAndTrivyDatabaseDates(t *testing.T) {
	g := &grypeExec{dbJSON: grypeDBValid}
	h, _ := testHandler(t, testConfig(t, ""), g, "2026-12-09T12:00:00Z", 0)
	md := metadata(t, h)
	p := md.Properties
	if p["harbor.scanner-adapter/engine.grype.db"] != "2026-12-10T06:26:23Z" || p["harbor.scanner-adapter/engine.trivy.db"] != "2026-12-09T12:00:00Z" {
		t.Errorf("per-engine dates: %v", p)
	}
	if p[harbor.PropVulnDBUpdatedAt] != "2026-12-09T12:00:00Z" {
		t.Errorf("db-updated-at = %q, want the older (trivy) date", p[harbor.PropVulnDBUpdatedAt])
	}
	if md.Scanner.Name != "grype+trivy" || md.Scanner.Version != "0.122.1" {
		t.Errorf("scanner = %+v", md.Scanner)
	}
}

// The date is read from the engines again after the info TTL, not
// captured at startup: a database that is replaced while the pod runs
// moves the property.
func TestDatabaseDateFollowsAReplacedDatabase(t *testing.T) {
	g := &grypeExec{dbJSON: `{"built":"2026-12-01T00:00:00Z","valid":true}`}
	h, _ := testHandler(t, testConfig(t, ""), g, "2026-12-05T00:00:00Z", 60*time.Millisecond)
	if got := metadata(t, h).Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-01T00:00:00Z" {
		t.Fatalf("initial = %q", got)
	}
	g.set(`{"built":"2026-12-10T06:26:23Z","valid":true}`, nil)
	time.Sleep(100 * time.Millisecond)
	md := metadata(t, h)
	if md.Properties["harbor.scanner-adapter/engine.grype.db"] != "2026-12-10T06:26:23Z" {
		t.Errorf("grype date did not follow: %v", md.Properties)
	}
	if got := md.Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-05T00:00:00Z" {
		t.Errorf("db-updated-at = %q, want trivy's now-older date", got)
	}
}

// A missing Grype database must neither fail nor block startup: the
// handler comes up, says why in a warning that carries Grype's own message
// and stderr, and /metadata simply has no Grype date.
func TestMissingGrypeDatabaseIsAWarningNotAnError(t *testing.T) {
	g := &grypeExec{
		dbJSON: grypeDBMissing,
		dbErr:  errors.New("run grype: exit status 1: stderr: [0000] ERROR database does not exist"),
	}
	start := time.Now()
	h, logs := testHandler(t, testConfig(t, ""), g, "2026-12-09T12:00:00Z", 0)
	if time.Since(start) > 5*time.Second {
		t.Fatalf("startup took %v", time.Since(start))
	}
	md := metadata(t, h)
	if _, ok := md.Properties["harbor.scanner-adapter/engine.grype.db"]; ok {
		t.Errorf("no database, no date: %v", md.Properties)
	}
	if md.Properties[harbor.PropVulnDBUpdatedAt] != "2026-12-09T12:00:00Z" {
		t.Errorf("the date Trivy knows must still be reported: %v", md.Properties)
	}
	if md.Scanner.Version != "0.122.1" {
		t.Errorf("the grype version is independent of the database: %q", md.Scanner.Version)
	}
	out := logs.String()
	for _, want := range []string{"level=WARN", "database does not exist", "stderr: [0000] ERROR database does not exist"} {
		if !strings.Contains(out, want) {
			t.Errorf("the warning must contain %q:\n%s", want, out)
		}
	}
}

// With the default single "grype" engine the legacy path stays in
// charge: no engine.* properties, but the date is still read from Grype.
func TestSingleGrypeEngineKeepsLegacyPathAndGetsTheDate(t *testing.T) {
	g := &grypeExec{dbJSON: grypeDBValid}
	cfg := testConfig(t, "grype")
	if cfg.UseEnginePath() {
		t.Fatal("grype alone must take the legacy path")
	}
	h, _ := testHandler(t, cfg, g, "", 0)
	md := metadata(t, h)
	if md.Scanner.Name != "Grype" {
		t.Errorf("scanner name = %q", md.Scanner.Name)
	}
	if md.Properties[harbor.PropVulnDBUpdatedAt] != "2026-12-10T06:26:23Z" {
		t.Errorf("db-updated-at = %v", md.Properties)
	}
	for k := range md.Properties {
		if strings.HasPrefix(k, "harbor.scanner-adapter/engine.") {
			t.Errorf("legacy path must not grow engine properties: %s", k)
		}
	}
}

// SCANNER_ENGINES=trivy: Grype is neither started nor asked.
func TestTrivyOnlyNeverAsksGrype(t *testing.T) {
	g := &grypeExec{dbJSON: grypeDBValid}
	var calls int32
	counting := &countingExec{inner: g, n: &calls}
	cfg := testConfig(t, "trivy")
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	runner := newGrypeRunner(cfg, logger)
	runner.Exec = counting
	h, err := newHandler(cfg, logger, job.NewMemoryStore(), runner, trivyStub{db: "2026-12-09T12:00:00Z"}, 0, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	md := metadata(t, h)
	if md.Properties[harbor.PropVulnDBUpdatedAt] != "2026-12-09T12:00:00Z" {
		t.Errorf("db-updated-at = %v", md.Properties)
	}
	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("grype was run %d times although it is not an active engine", calls)
	}
}

type countingExec struct {
	inner *grypeExec
	n     *int32
}

func (c *countingExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	atomic.AddInt32(c.n, 1)
	return c.inner.Run(ctx, name, args, env)
}
