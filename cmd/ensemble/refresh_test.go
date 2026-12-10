package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/trivy"
)

func logsAt(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func envOf(env []string, key string) (string, bool) {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return strings.TrimPrefix(e, key+"="), true
		}
	}
	return "", false
}

// ── what the configuration turns into ────────────────────────────────

// The ensemble builds the Trivy driver with its path, timeout and TLS
// flags set, which is exactly what used to switch off the driver's
// "skip the database update" default: every scan ran with
// TRIVY_SKIP_DB_UPDATE=false and, a day after the pod started, failed
// because Trivy sent the image pull's token to the database registry.
// This builds the driver the way main does and looks at what a scan runs
// with.
func TestTheTrivyDriverMainBuildsScansWithoutUpdatingAnyDatabase(t *testing.T) {
	t.Setenv("SCANNER_REGISTRY_INSECURE_SKIP_TLS", "true")
	t.Setenv("SCANNER_TRIVY_PATH", "/usr/bin/trivy")
	cfg := testConfig(t, "")
	d := newTrivyDriver(cfg)
	cmd, err := d.BuildCommand(engine.Target{Registry: "https://harbor.example", Repository: "p/r", Digest: "sha256:00", Auth: "Bearer tok"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{trivy.EnvSkipDBUpdate, trivy.EnvSkipJavaDBUpdate} {
		if v, ok := envOf(cmd.Env, key); !ok || v != "true" {
			t.Errorf("%s = %q (present=%v), a scan must never update a database", key, v, ok)
		}
	}
	if v, _ := envOf(cmd.Env, trivy.EnvToken); v != "tok" {
		t.Errorf("the image pull still needs its token, %s = %q", trivy.EnvToken, v)
	}
	if d.Opts.MaxDBAge != 120*time.Hour {
		t.Errorf("SCANNER_DB_MAX_AGE default must reach the driver, got %v", d.Opts.MaxDBAge)
	}
}

func TestTrivySkipDBUpdateCanBeSwitchedOffByTheOperator(t *testing.T) {
	t.Setenv("SCANNER_TRIVY_SKIP_DB_UPDATE", "false")
	t.Setenv("SCANNER_DB_MAX_AGE", "0")
	d := newTrivyDriver(testConfig(t, ""))
	cmd, _ := d.BuildCommand(engine.Target{Registry: "https://h", Repository: "r", Digest: "sha256:00"})
	if v, _ := envOf(cmd.Env, trivy.EnvSkipDBUpdate); v != "false" {
		t.Errorf("%s = %q", trivy.EnvSkipDBUpdate, v)
	}
	if d.Opts.MaxDBAge != 0 {
		t.Errorf("max age = %v", d.Opts.MaxDBAge)
	}
}

func TestGrypeScansNeverUpdateItsDatabaseByDefault(t *testing.T) {
	var logs bytes.Buffer
	runner := newGrypeRunner(testConfig(t, ""), logsAt(&logs))
	cmd, err := runner.BuildCommand(harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example"},
		Artifact: harbor.Artifact{Repository: "p/r", Digest: "sha256:00"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := envOf(cmd.Env, grype.EnvDBAutoUpdate); v != "false" {
		t.Errorf("%s = %q", grype.EnvDBAutoUpdate, v)
	}
}

// Both settings on: the refresher wins and the operator is told. The
// alternative, refusing to start, would crash-loop a deployment that
// switched auto-update on to get past Grype's five-day limit.
func TestRefresherWinsOverGrypeAutoUpdateAndSaysSo(t *testing.T) {
	t.Setenv("SCANNER_GRYPE_DB_AUTO_UPDATE", "true")
	cfg := testConfig(t, "")
	if !cfg.DBAutoUpdate || !cfg.RefresherEnabled() {
		t.Fatalf("test setup: %+v", cfg)
	}
	var logs bytes.Buffer
	got := resolveDBUpdates(cfg, logsAt(&logs))
	if got.DBAutoUpdate {
		t.Error("Grype must not update during scans while the refresher is on")
	}
	out := logs.String()
	for _, want := range []string{"level=WARN", "SCANNER_GRYPE_DB_AUTO_UPDATE=true is ignored", "SCANNER_DB_REFRESH_INTERVAL=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("the warning must contain %q:\n%s", want, out)
		}
	}
	runner := newGrypeRunner(got, logsAt(&logs))
	cmd, _ := runner.BuildCommand(harbor.ScanRequest{Registry: harbor.Registry{URL: "https://h"}, Artifact: harbor.Artifact{Repository: "r", Digest: "sha256:00"}})
	if v, _ := envOf(cmd.Env, grype.EnvDBAutoUpdate); v != "false" {
		t.Errorf("scans ran with %s=%q", grype.EnvDBAutoUpdate, v)
	}
}

func TestGrypeAutoUpdateStaysWhenTheRefresherIsOff(t *testing.T) {
	t.Setenv("SCANNER_GRYPE_DB_AUTO_UPDATE", "true")
	t.Setenv("SCANNER_DB_REFRESH_INTERVAL", "0")
	var logs bytes.Buffer
	got := resolveDBUpdates(testConfig(t, ""), logsAt(&logs))
	if !got.DBAutoUpdate || logs.Len() != 0 {
		t.Errorf("auto-update = %v, log = %q: nothing to resolve without the refresher", got.DBAutoUpdate, logs.String())
	}
}

// ── the refresher, wired ─────────────────────────────────────────────

// updatingGrype is the grype binary: `db update` moves the database date
// that `db status` reports.
type updatingGrype struct {
	*grypeExec
	mu      sync.Mutex
	updates int
	builtAt string
}

func (u *updatingGrype) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "db" && args[1] == "update" {
		u.mu.Lock()
		u.updates++
		u.mu.Unlock()
		u.grypeExec.set(`{"built":"`+u.builtAt+`","valid":true}`, nil)
		return nil, nil
	}
	return u.grypeExec.Run(ctx, name, args, env)
}

func (u *updatingGrype) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.updates
}

// refreshingTrivy is a Trivy driver that can refresh, optionally held up.
type refreshingTrivy struct {
	mu        sync.Mutex
	db, next  string
	refreshes int
	hold      chan struct{} // when set, RefreshDB waits for it to be closed
	inRefresh chan struct{} // receives one value when RefreshDB starts
}

func (r *refreshingTrivy) Info(context.Context) (engine.Info, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return engine.Info{Name: "trivy", Version: "0.77.0", DB: r.db}, nil
}

func (r *refreshingTrivy) Scan(context.Context, engine.Target) ([]harbor.VulnerabilityItem, error) {
	return nil, nil
}

func (r *refreshingTrivy) RefreshDB(ctx context.Context) error {
	if r.inRefresh != nil {
		r.inRefresh <- struct{}{}
	}
	if r.hold != nil {
		select {
		case <-r.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshes++
	r.db = r.next
	return nil
}

func wiredRefresher(t *testing.T, engines string, ttl time.Duration) (*updatingGrype, *refreshingTrivy, http.Handler, func(context.Context, []string) []string) {
	t.Helper()
	cfg := testConfig(t, engines)
	var logs bytes.Buffer
	logger := logsAt(&logs)
	ug := &updatingGrype{grypeExec: &grypeExec{dbJSON: grypeDBValid}, builtAt: "2026-12-11T06:00:00Z"}
	tr := &refreshingTrivy{db: "2026-12-09T12:00:00Z", next: "2026-12-11T00:00:00Z"}
	runner := newGrypeRunner(cfg, logger)
	runner.Exec = ug
	srv, err := newHandler(cfg, logger, job.NewMemoryStore(), runner, tr, ttl, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sched := newRefresher(cfg, logger, srv, runner, tr)
	return ug, tr, srv, sched.Round
}

// One round: both engines are refreshed through their own commands, and
// /metadata reports the new dates at once although its cache would hold
// for an hour.
func TestARefreshRoundUpdatesBothEnginesAndMetadataFollowsAtOnce(t *testing.T) {
	ug, tr, h, round := wiredRefresher(t, "", time.Hour)
	if got := metadata(t, h).Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-09T12:00:00Z" {
		t.Fatalf("before: %q", got)
	}
	if failed := round(context.Background(), nil); len(failed) != 0 {
		t.Fatalf("failed: %v", failed)
	}
	if ug.count() != 1 || tr.refreshes != 1 {
		t.Fatalf("grype db update ran %d times, trivy refreshed %d times, want once each", ug.count(), tr.refreshes)
	}
	md := metadata(t, h)
	if md.Properties["harbor.scanner-adapter/engine.grype.db"] != "2026-12-11T06:00:00Z" ||
		md.Properties["harbor.scanner-adapter/engine.trivy.db"] != "2026-12-11T00:00:00Z" ||
		md.Properties[harbor.PropVulnDBUpdatedAt] != "2026-12-11T00:00:00Z" {
		t.Errorf("/metadata did not follow the refresh: %v", md.Properties)
	}
}

// SCANNER_ENGINES=trivy: Grype is not an active engine, so it is not
// refreshed either.
func TestOnlyActiveEnginesAreRefreshed(t *testing.T) {
	ug, tr, _, round := wiredRefresher(t, "trivy", time.Hour)
	round(context.Background(), nil)
	if ug.count() != 0 || tr.refreshes != 1 {
		t.Fatalf("grype updates=%d trivy refreshes=%d", ug.count(), tr.refreshes)
	}
}

// A scan that arrives during a refresh waits (Pending), and starts when
// the refresh is over: the server and the refresher share one gate.
func TestScansWaitForTheWiredRefresherAndThenRun(t *testing.T) {
	_, tr, h, round := wiredRefresher(t, "", time.Hour)
	tr.hold, tr.inRefresh = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan []string)
	go func() { done <- round(context.Background(), nil) }()
	<-tr.inRefresh // the round holds the gate (grype is refreshed, trivy is held up)

	body, _ := json.Marshal(harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example"},
		Artifact: harbor.Artifact{Repository: "p/r", Digest: "sha256:00", MimeType: harbor.MimeTypeOCIArtifact},
	})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/v1/scan", bytes.NewReader(body)))
	var resp harbor.ScanResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != http.StatusAccepted {
		t.Fatalf("POST /scan = %d %s", rr.Code, rr.Body)
	}
	report := func() int {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/api/v1/scan/"+resp.ID+"/report", nil))
		return r.Code
	}
	time.Sleep(100 * time.Millisecond)
	if code := report(); code != http.StatusFound {
		t.Fatalf("during a refresh the scan must still be pending (302), got %d", code)
	}
	close(tr.hold)
	if failed := <-done; len(failed) != 0 {
		t.Fatal(failed)
	}
	deadline := time.Now().Add(5 * time.Second)
	for report() == http.StatusFound {
		if time.Now().After(deadline) {
			t.Fatal("the scan never ran after the refresh")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if code := report(); code != http.StatusOK {
		t.Fatalf("report = %d", code)
	}
}

func TestDefaultsEnableTheRefresherTheLimitsAndTheAgeCheck(t *testing.T) {
	cfg := testConfig(t, "")
	if !cfg.RefresherEnabled() || cfg.DBRefreshInterval != 6*time.Hour || cfg.MaxConcurrent != 2 || cfg.DBMaxAge != 120*time.Hour || !cfg.TrivySkipDBUpdate {
		t.Fatalf("defaults: %+v", cfg)
	}
}
