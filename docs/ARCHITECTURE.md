# Architecture

harbor-scanner-ensemble is a [Harbor](https://goharbor.io) scanner adapter that
runs several scanning engines (today Grype and Trivy) for every scan and
reports one merged, deterministic result. Harbor sees a single scanner,
blocks on the union of what the engines find, and one CVE allowlist applies
to all of them.

It is a thin wiring (`cmd/ensemble`) around
[harbor-scanner-toolkit](https://github.com/TechPrototyper/harbor-scanner-toolkit),
which holds the implementation: the Harbor API types and HTTP handler, the job
store, the engine drivers, the merge. This document describes the behaviour of
the two together. File and package names below are the toolkit's.

## Goals and non-goals

Goals

* One Harbor scanner, n engines, one report. Harbor keeps its one-scanner-per-project model.
* The gate covers the union of the engines' findings, and every finding says
  which engine reported it.
* The same input gives the same report. No model, no heuristics, no
  randomness in the scan path: the report decides whether an image is
  released, so every decision has to be explainable from the inputs.
* A failing engine is visible, not silently ignored.
* Nothing outside the adapter has to change: no Harbor fork, no patch.

Non-goals

* Choosing engines per project or per scan. The set is fixed per deployment
  (`SCANNER_ENGINES`).
* High availability or persistence. Jobs live in memory, so exactly one
  replica runs (the chart refuses more) and a restart forgets pending jobs.
* Authentication of the adapter itself. Restrict access with network policy.
* Scanning anything but vulnerabilities of OS and language packages
  (`trivy --scanners vuln`; no secrets, misconfiguration or licences).
* Unattended recovery from a broken database. The adapter refreshes the
  databases on a schedule and keeps the old one when a refresh fails, but a
  database too old to scan with makes scans fail visibly (see "Database
  handling"); it does not degrade quietly.

## Request flow

```
Harbor ── POST /api/v1/scan ──▶ job store (Pending) ──▶ 202 + job id
                                     │
                                     ▼  goroutine
                          wait for a free scan slot (SCANNER_MAX_CONCURRENT)
                          and for any database refresh to finish; job: Running
                                     │
                                     ▼
                          engine.RunAll: every engine in parallel,
                          each with its own timeout
                                     │
                                     ▼
                          merge.Merge ──▶ report (Finished) or error (Failed)

Harbor ── GET /api/v1/scan/{id}/report ──▶ 302 while pending, 200 when finished
```

Harbor's registry credentials (`Basic` or `Bearer`) are handed to each engine
through environment variables of the child process, never on a command line
and never logged. `GET /api/v1/metadata` and `GET /healthz` complete the
surface. With the default single engine `grype` the server takes the legacy
single-runner path (no merge, no provenance prefix); with any other
`SCANNER_ENGINES` it takes the multi-engine path described here.

A scan that has to wait (all slots busy, or a database refresh running) stays
`Pending`, which Harbor sees as the same `302` it gets for any unfinished
job. It becomes `Running` when it is admitted, and the engines' timeouts start
then: time spent in the queue never counts against a scan, however long
Harbor's "scan all" makes it wait. `SCANNER_QUEUE_TIMEOUT` (one hour by
default) bounds the wait; a scan that exceeds it fails with a message that
says what it was still waiting for, and a scan that is still queued when the
adapter shuts down fails the same way instead of vanishing.

## The engine driver interface

```go
type Driver interface {
    Info(ctx context.Context) (Info, error)
    Scan(ctx context.Context, t Target) ([]harbor.VulnerabilityItem, error)
}

type Target struct {
    Repository, Digest string
    Registry string // registry URL
    Auth     string // Authorization header value from Harbor
}

type Info struct{ Name, Version, DB string } // DB: build date of the vulnerability database
```

A driver returns **Harbor items**, not its engine's raw format, so the merge
only ever sees one model. It sets `vendor_attributes["source"]` to its engine's
name and, when it reports a finding under a canonical CVE instead of the
identifier its engine used, `vendor_attributes["source_id"]`.

* `pkg/grype` runs `grype registry:<host>/<repository>@<digest> -o json`.
* `pkg/trivy` runs `trivy image --format json --quiet --scanners vuln <host>/<repository>@<digest>`.

`engine.RunAll` runs all selected drivers in parallel, each under its own timeout
(`SCANNER_ENGINE_TIMEOUT`); one driver's failure or panic never cancels
another, and its result carries the error. The registry refuses two engines
whose names start with the same letter, because that letter is the provenance
marker. `SCANNER_ENGINES` currently accepts `grype` and `trivy`; a further
engine also has to be added to the list of known names in `pkg/config`.

## What makes two findings the same

The merge key is `(canonical ID, package, normalised version)`.

**Identifier.** A `CVE-…` identifier is canonical. Engines report one
vulnerability under different identifiers (CVE, GHSA, `GO-…`, vendor
advisories), so a driver resolves its engine's identifier to a CVE where the
engine's own data allows it. The Grype driver does this (`SCANNER_PREFER_CVE`,
default on): a non-CVE finding is reported under the first CVE in its
`relatedVulnerabilities`, and the original identifier is kept as `source_id`
so the report still says what the engine called it. Trivy mostly reports CVEs;
a non-CVE identifier it reports stays as it is, also recorded as `source_id`.
Anything unresolvable keeps its original identifier.

**Package.** Names are compared as given. `NormalizePackage` is a hook of the
merge options for engines that disagree about names (source against binary
package); the ensemble leaves it at the identity, because for Go modules and
the distribution packages measured so far the engines agree.

**Version.** A leading `v` and then a leading `go` are stripped. Go's standard
library is `v1.24.13` to Trivy and `go1.24.13` to Grype, and without the
normalisation not one standard-library finding merges.

**Within one engine.** Findings with the same key are folded too. Grype
reports some vulnerabilities twice, once under the CVE and once under a `GO-…`
entry that resolves to the same CVE (48 of the 115 findings below); Trivy does
not.

Measured on two real reports of the same image on the same day (the golden
fixtures in `pkg/merge/testdata`: Grype 163 matches, Trivy 94 findings):

| Step | Findings in both |
|---|---|
| keys as reported | 2 |
| + CVE identifiers | 44 |
| + version normalisation | **94** |

Grype's 163 matches fold into 115 findings; the merged report has 115, of
which 94 were found by both engines and 21 by Grype alone.

## How the fields merge

| Field | Rule |
|---|---|
| `severity` | highest wins (Critical > High > Medium > Low > Negligible > Unknown). Of the 94 shared findings 19 had different severities; every one is reported at the higher level |
| `fix_version` | the engines' values split on commas, trimmed, deduplicated, sorted as plain strings (byte-wise, not version order) and joined with `,` |
| `description` | the longest non-empty one, behind the provenance prefix |
| `links` | union, deduplicated; engines in name order, then each engine's own order |
| `preferred_cvss` | highest V3 score (with its vector) and highest V2 score (with its vector), each independently |
| `vendor_attributes.CVSS` | per scoring source, see below |
| `cwe_ids` | union, sorted |
| `layer` | first non-empty |
| `vendor_attributes` | union of the engines' attributes (for a key both set, the engine whose name sorts last wins) with `source` and `source_id` removed, plus the provenance keys below |

**Fix versions.** Trivy lists several release branches in one string
(`17.0.21.1, 21.0.13.1`); Grype reports one version per finding. For that
version the driver uses Grype's own `matchDetails[].fix.suggestedVersion` (the
smallest fix above the installed version, computed with Grype's comparators)
and falls back to the first entry of `fix.versions` only if Grype made no
suggestion. That list is sorted ascending, so its first entry is the oldest
branch's fix: for Go's standard library 1.26.2 it named 1.25.10, a version
below the one installed. On the golden data that affected 26 of 115 findings.
Splitting and deduplicating in the merge is what keeps `21.0.13.1` from
appearing twice. The version lists as the engines gave them stay available in
`fix_by_source`.

**CVSS.** Harbor's portal fills its CVSS3 column from
`vendor_attributes.CVSS`, a map `{source: {V3Score, V3Vector, V2Score,
V2Vector}}` (Trivy's native shape; absent fields omitted), printing
`<source>: <V3Score>` for every key. Both drivers write it. Trivy keeps its
vendor keys (`nvd`, `redhat`, `ghsa`, `bitnami`, …). The Grype driver names
each score's source the same way: `nvd@nist.gov` is `nvd`; any other non-empty
source keeps its name; an empty source (Grype leaves it empty for GitHub
advisory scores and for distribution vendors' own scores) is named after the
namespace of the record it came from (`nvd:*` → `nvd`, `github:*` → `ghsa`,
`<distro>:distro:…` → the distribution, anything else → `grype`). If a Grype
vulnerability has no 3.x/2.x score of its own, the score (and an empty
description) is taken from the related record with the same ID as the reported
finding, or, for an advisory covering several CVEs, from the related record
with the highest v3 score; never another vulnerability's text. CVSS 4.0 has no
field in Harbor's model, so a v4-only finding has no score.

The merge builds one map per finding as the union over sources. If both
engines have an entry for the same source, the entry with the higher V3 score
is kept as a whole, then the higher V2 score, then the engine whose name
sorts first. On the golden data 111 of 115 findings carry the attribute.

**CWE.** Grype writes `cwes[]` as `{cve, cwe, source, type}`. The driver reads
`cwe`, drops empty IDs and repeats. Merged, 107 of 115 findings carry a CWE.

The report severity is the highest item severity, and items are sorted by
severity (descending), ID, package, version.

## Provenance

Harbor's UI shows no vendor attributes other than the CVSS scores, so
provenance is also a prefix on every description (`SCANNER_PROVENANCE_PREFIX`, default on):

* `(*)` — every engine that ran successfully reported it
* `(G)`, `(T)`, `(GT)` — the sorted initials of the engines that did

On the golden data: `(*)` 94, `(G)` 21, `(T)` 0. For machines, the same
information and what each engine said are in `vendor_attributes`:

```json
{
  "sources": ["grype", "trivy"],
  "severity_by_source": {"grype": "Medium", "trivy": "High"},
  "ids_by_source": {"grype": "GHSA-…", "trivy": "CVE-…"},
  "fix_by_source": {"grype": "1.26.3", "trivy": "1.25.10, 1.26.3"},
  "CVSS": {"nvd": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/…"}, "redhat": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/…"}}
}
```

Together they make every merge decision reconstructible without the raw reports.

## Determinism

The same engine results give the same list of findings, byte for byte:

* every fold decision is taken in a canonical order, engines sorted by name and
  then each engine's own item order, so the order of the results does not matter;
* nothing is ever built by ranging over a map; ties are broken by explicit rules
  (the lower ID, the first in fold order);
* the output is sorted.

Tests run the merge twice and with the engines swapped over the golden reports
and compare the JSON. What is not deterministic is the report envelope:
`generated_at` is the wall-clock time of the scan, and the engines themselves
change with their databases.

## Failure handling

If an engine fails (error, timeout, panic), the scan fails and the error names
every failed engine: a gate that silently drops an engine is worse than one
that visibly fails. With `SCANNER_ALLOW_PARTIAL=true` the scan succeeds with
the engines that finished; failed engines contribute nothing and do not count
for the `(*)` marker: with one of two engines failed, what the other found is
marked `(*)`, not `(G)` or `(T)`. Turn it on only if scanning with fewer engines beats
not scanning.

## Database handling

Both engines need their vulnerability database on a writable volume
(`readOnlyRootFilesystem` is on; each engine also needs `HOME` and `TMPDIR`
there, see [DEPLOYING-ON-KUBERNETES.md](DEPLOYING-ON-KUBERNETES.md)). The
databases are large: on disk about 3.8 GB for Grype, 2.0 GB for Trivy's
vulnerability database and 1.6 GB for Trivy's Java index database (measured
December 2026; they grow).

* **At pod start**, init containers of the same image download the databases
  into one `emptyDir` per engine: `grype db update`,
  `trivy image --download-db-only --quiet` and
  `trivy image --download-java-db-only --quiet`. Trivy needs two commands
  because it stops after the first of the two flags.
* **While the pod runs**, the adapter refreshes them itself every
  `SCANNER_DB_REFRESH_INTERVAL` (six hours by default; zero turns it off),
  with the same three commands, run by the adapter process in the adapter
  container. The first refresh is one interval after start, not at start. No
  registry credential is passed to them.
* **Scans never update a database.** Grype runs with
  `GRYPE_DB_AUTO_UPDATE=false`, Trivy with `TRIVY_SKIP_DB_UPDATE=true` and
  `TRIVY_SKIP_JAVA_DB_UPDATE=true`.

**Why scans must not update.** Trivy passes the registry credential of the
image pull, the bearer token the adapter sets as `TRIVY_REGISTRY_TOKEN`, on
to the registry that serves its databases as well. That registry answers
`UNAUTHORIZED` (mirror.gcr.io) or `DENIED: invalid token` (ghcr.io), and Trivy
does not retry it. A Trivy that updates during a scan therefore works until its
database says an update is due, about a day after it was fetched, and then
fails every scan. The same holds for the Java index database, which Trivy opens
lazily the first time it meets a JAR in a layer it has not analysed before
(it fails the scan if that database is missing and its update is skipped, so
the refresher and the init containers fetch it). Grype has a different problem:
it replaces its database by deleting the old directory and renaming the new one
into place, with no lock, so a scan that starts during the replacement finds
"database does not exist".

**Scans and refreshes take turns.** Every scan holds a read lock for as long
as its engines run; a refresh holds the write lock. A refresh therefore waits
for the scans in progress, and scans that arrive while one is due or running
wait for it. The lock is global, not per engine: every scan runs every active
engine, so a per-engine lock would add bookkeeping and no concurrency. A
refresh that is waiting keeps new scans out (otherwise a steady stream of
overlapping scans would keep it out for ever). The wait is bounded by
`SCANNER_DB_REFRESH_WAIT` (15 minutes): a scan that hangs does not hold the
databases hostage, the round is skipped with a warning, the scans are let in
again, and the refresh is tried again early. A round holds the lock for all
engines, one after the other; each engine has its own timeout
(`SCANNER_DB_REFRESH_TIMEOUT`, ten minutes).

**Failure.** A refresh that fails (network, registry, timeout) is logged at
`warn` with the engine's own message, the engine keeps its old database, and the
next engine still runs. The engines that failed are tried once more early (a
quarter of the interval, at most 30 minutes), then wait for their regular turn.
The adapter never exits because of a refresh. Each successful refresh logs one
line with the engine, the duration and the database date before and after
(`db_change`).

**No quiet staleness.** Trivy accepts a database of any age once its update is
skipped. The adapter therefore refuses to scan with Trivy when the database was
built longer ago than `SCANNER_DB_MAX_AGE` (120 hours, the same rule Grype
applies on its own); the error names the database's date and the limit, and with
`SCANNER_ALLOW_PARTIAL=false` the scan fails. The date comes from `trivy version
--format json` and is remembered for five minutes and forgotten after a refresh,
so the check starts no process per scan. If the date cannot be read the scan
fails too. Grype's own refusal (database built more than five days ago) reaches
the scan error unchanged. The check covers the vulnerability database; the Java
index database is refreshed on the same schedule and its refresh failures are
logged, but its age is not checked.

**Trivy updates when it is due, not when we ask.** `trivy image
--download-db-only` only downloads when the local database's `NextUpdate` has
passed (Trivy publishes a database about every six hours, with `NextUpdate`
24 hours after its build). A shorter refresh interval makes the adapter check
more often, not Trivy's database fresher than that. Grype's database is
published daily, and `grype db update` always asks.

**Grype's own update.** `SCANNER_GRYPE_DB_AUTO_UPDATE=true` is the alternative:
Grype updates itself during scans, with the race described above. With the
refresher on, the setting is ignored and the adapter says so in its log at
start; set `SCANNER_DB_REFRESH_INTERVAL=0` to use Grype's own update instead.
Refusing to start would have turned an upgrade of a deployment that enabled it
(a workaround for the five-day limit) into a crash loop.

`GET /api/v1/metadata` reports `scanner.name` (the engine names joined with
`+`), `scanner.version` (Grype's version, when Grype is active) and, as properties, every engine's
version (`harbor.scanner-adapter/engine.<name>`) and database build date
(`….<name>.db`). `harbor.scanner-adapter/vulnerability-database-updated-at` is the
oldest of the engines' dates: a report is only as current as the stalest
database behind it. The engines are asked (`Info`) when that answer is older
than ten minutes, so the dates follow a database that was replaced under the
running pod, and `/metadata` itself does not start a process per request.

Grype's date comes from `grype db status -o json` (`grype version` has no
database information), under a timeout of ten seconds and without network
access. A missing or invalid database, or a failing call, gives no date and one
warning in the log with Grype's own message and its stderr. It never prevents
startup. Trivy's date comes from `trivy version --format json`.

## Configuration

All keys are environment variables; invalid values stop the process at startup.

| Variable | Default | Meaning |
|---|---|---|
| `SCANNER_ENGINES` | `grype,trivy` | active engines, comma separated |
| `SCANNER_ENGINE_TIMEOUT` | `5m` | timeout per engine; they run in parallel |
| `SCANNER_ALLOW_PARTIAL` | `false` | succeed with the engines that finished |
| `SCANNER_PROVENANCE_PREFIX` | `true` | the `(*)`, `(G)`, `(T)` markers |
| `SCANNER_PREFER_CVE` | `true` | report findings under their CVE where Grype relates them to one |
| `SCANNER_GRYPE_PATH` / `SCANNER_TRIVY_PATH` | `grype` / `trivy` (`/usr/bin/…` in the image) | engine binaries |
| `SCANNER_SCAN_TIMEOUT` | `5m` | additional timeout of one Grype run |
| `SCANNER_GRYPE_DB_AUTO_UPDATE` | `false` | let Grype update its database per scan; ignored while the refresher is on |
| `SCANNER_TRIVY_SKIP_DB_UPDATE` | `true` | Trivy scans never update a database (leave it on, see "Database handling") |
| `SCANNER_DB_REFRESH_INTERVAL` | `6h` | the adapter refreshes the databases this often; `0` or negative turns it off |
| `SCANNER_DB_REFRESH_TIMEOUT` | `10m` | timeout of one engine's refresh |
| `SCANNER_DB_REFRESH_WAIT` | `15m` | how long a refresh waits for running scans before it skips the round |
| `SCANNER_DB_MAX_AGE` | `120h` | Trivy scans fail with a database built longer ago than this; `0` turns the check off |
| `SCANNER_MAX_CONCURRENT` | `2` | scans running at once; `0` means unlimited |
| `SCANNER_QUEUE_TIMEOUT` | `1h` | how long a scan may wait for a slot or a refresh; `0` means for ever |
| `SCANNER_REGISTRY_INSECURE_SKIP_TLS` / `SCANNER_REGISTRY_USE_HTTP` | `false` | registry connection options |
| `SCANNER_API_ADDR` | `:8080` | listen address |
| `SCANNER_JOB_TTL` / `SCANNER_CLEANUP_INTERVAL` | `1h` / `5m` | how long finished jobs are kept; `0` disables cleanup |
| `SCANNER_LOG_LEVEL` | `info` | debug, info, warn, error |

## Why no model in the scan path

Two real reports of one image are two stable, versioned JSON schemas, and
the differences between them are mechanical: identifier spelling, a `v` or `go`
prefix, a space after a comma, an engine's severity scale. Explicit rules
handle those with identical results every time. A model would add
nondeterminism and latency to the decision that releases or blocks an image.
Analysing discrepancies between engines offline, to find new normalisation
rules, is a different matter and has no effect on the gate.
