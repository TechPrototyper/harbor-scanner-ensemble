# harbor-scanner-ensemble

A [Harbor](https://goharbor.io) scanner adapter that runs **Grype and Trivy
at once** and merges their findings into a single report.

Harbor allows exactly one scanner per project. This adapter works with that
limit instead of against it: Harbor sees one scanner, the gate blocks on the
union of what both engines find, and one CVE allowlist entry covers both.

Findings carry their origin. In Harbor's UI, as a prefix on the description:

```
(*) A malicious SSH peer could send unsolicited …     ← both engines
(G) Improper certificate validation in …              ← Grype only
(T) Denial of service in …                            ← Trivy only
```

Same repository as the single-engine
[harbor-scanner-grype](https://github.com/TechPrototyper/harbor-scanner-grype)?
No — both are thin wirings around
[harbor-scanner-toolkit](https://github.com/TechPrototyper/harbor-scanner-toolkit),
which holds the shared implementation. Use the grype adapter if you want one
engine, this one if you want several.

## Why run two scanners

The same image, scanned twice on the same day:

| | Both engines | Grype only | Trivy only |
|---|---|---|---|
| Grype 0.112, older databases | 94 | 21 | 0 |
| Grype 0.118, current databases | 58 | 1 | 40 |

In the morning Trivy added nothing. In the afternoon it contributed 40
findings Grype missed. **Which scanner sees more is a property of the
database state, not of the scanner** — so picking one and trusting it is a
bet that expires. Running both and taking the union does not.

Severity works the same way. Of 94 findings both engines agreed on, 19 had a
different severity. The merge takes the highest, which is the only safe
direction for a gate:

| CVE | Package | Grype | Trivy | Reported |
|---|---|---|---|---|
| CVE-2026-39834 | golang.org/x/crypto | Critical | Medium | **Critical** |
| CVE-2026-25681 | golang.org/x/net | Medium | High | **High** |

A threshold of "block at Critical" would have let the first one through with
Trivy alone.

## Install

```bash
helm install harbor-scanner-ensemble \
  oci://ghcr.io/techprototyper/charts/harbor-scanner-ensemble \
  --namespace harbor
```

Then register it in Harbor under **Administration → Interrogation Services →
New Scanner**:

* Endpoint: `http://harbor-scanner-ensemble.harbor.svc:8080`
* **Tick "Use internal registry address".** Without it Harbor hands out its
  external address, and Grype refuses the resulting token realm with
  `invalid realm in www-authenticate: … is a private or link-local address`.

A scanner alone blocks nothing. Per project you also want **auto scan on
push**, **prevent vulnerable images from running**, and a severity
threshold. The CVE allowlist is then your exception mechanism, and it now
applies to both engines at once.

If the pod does not come up, or the release never applies, read
[docs/DEPLOYING-ON-KUBERNETES.md](docs/DEPLOYING-ON-KUBERNETES.md). Three
failures cost us a deployment each, and none of them is reported by
`helm lint` or `helm template`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SCANNER_ENGINES` | `grype,trivy` | active engines, comma separated |
| `SCANNER_ENGINE_TIMEOUT` | `5m` | timeout per engine; they run in parallel, so a scan costs the slowest, not the sum |
| `SCANNER_ALLOW_PARTIAL` | `false` | keep a scan successful when an engine fails |
| `SCANNER_PROVENANCE_PREFIX` | `true` | the `(*)`, `(G)`, `(T)` markers |
| `SCANNER_PREFER_CVE` | `true` | report GHSA-only findings under their CVE, so allowlists match |
| `SCANNER_GRYPE_PATH` | `/usr/bin/grype` | Grype binary |
| `SCANNER_TRIVY_PATH` | `/usr/bin/trivy` | Trivy binary |
| `SCANNER_REGISTRY_USE_HTTP` | `false` | plain HTTP to the registry |
| `SCANNER_LOG_LEVEL` | `info` | debug, info, warn, error |
| `SCANNER_DB_REFRESH_INTERVAL` | `6h` | the adapter refreshes the engines' databases this often; `0` turns it off |
| `SCANNER_DB_REFRESH_TIMEOUT` | `10m` | timeout of one engine's refresh |
| `SCANNER_DB_REFRESH_WAIT` | `15m` | how long a refresh waits for running scans before it skips the round |
| `SCANNER_DB_MAX_AGE` | `120h` | Trivy scans fail with a database built longer ago than this; `0` turns the check off (Grype enforces its own five days) |
| `SCANNER_TRIVY_SKIP_DB_UPDATE` | `true` | Trivy scans never update a database; leave it on |
| `SCANNER_GRYPE_DB_AUTO_UPDATE` | `false` | let Grype update itself during scans; ignored while the refresher is on |
| `SCANNER_MAX_CONCURRENT` | `2` | scans running at once; `0` means unlimited. The others wait, pending for Harbor |
| `SCANNER_QUEUE_TIMEOUT` | `1h` | how long a scan may wait for a slot or a refresh before it fails; `0` means for ever |

`SCANNER_ALLOW_PARTIAL=false` is deliberate: a gate that silently drops an
engine is worse than one that visibly fails. Turn it on only if you would
rather scan with one engine than not at all.

The full list of settings, and how the engines' results are merged, is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Databases

Each engine's vulnerability database is downloaded when the pod starts, by init
containers of the same image, and then refreshed by the adapter itself every
six hours (`SCANNER_DB_REFRESH_INTERVAL`). A refresh waits for the scans in
progress, and scans that arrive meanwhile wait for it, so no scan ever meets a
database that is being replaced. A refresh that fails keeps the old database,
is logged, and is retried once early. Scans themselves never update a database:
Trivy would hand the registry token of the image pull to its own database
registry, which rejects it, and every scan would fail from the day its database
is due.

If the refresh stops working, scans do not quietly go stale: Grype refuses a
database built more than five days ago, and the adapter makes Trivy do the same
(`SCANNER_DB_MAX_AGE`), so with the default `SCANNER_ALLOW_PARTIAL=false` such
scans fail with an error that names the database's date.

The adapter container now needs outbound HTTPS to the engines' database hosts,
not only to Harbor; the list is in
[docs/DEPLOYING-ON-KUBERNETES.md](docs/DEPLOYING-ON-KUBERNETES.md), with the
disk and memory the databases need. `/metadata` reports both databases' build
dates, and Harbor's `vulnerability-database-updated-at` is the older of the
two. A missing Grype database is logged as a warning and never stops the
adapter from starting.

### Upgrading from 0.2.0

* Scans are limited to two at a time (`SCANNER_MAX_CONCURRENT`); more wait and
  stay pending in Harbor. Raise it, or set `0`, if your nodes can take more.
* Trivy no longer updates its database during a scan (it never could do that
  reliably, see above). It is refreshed by the adapter instead.
* The adapter container makes outbound connections it did not make before.
  Where egress is restricted, allow them or set
  `SCANNER_DB_REFRESH_INTERVAL=0` (and restart the pod to fetch new databases,
  as with 0.2.0).
* A Trivy database older than 120 hours fails scans. `SCANNER_DB_MAX_AGE=0`
  switches that off.
* `SCANNER_GRYPE_DB_AUTO_UPDATE=true` is ignored while the refresher is on.
* The pod needs about 12 GB of ephemeral storage for the databases (a refresh
  holds the old and the new Grype database side by side; see the deployment
  guide) and takes a couple of minutes to start cold.

## Building

Both engines are taken, unchanged, from their official images, and their
versions are build arguments (`GRYPE_VERSION`, `TRIVY_VERSION`); see
[deploy/README.md](deploy/README.md).

## Adding a third engine

Implement the toolkit's `Driver` interface, register it, and add its name to
the known engines in the toolkit's `pkg/config`. Nothing in the merge, the
provenance markers or the report assumes two engines — the registry only
insists that no two engine names start with the same letter, since that
letter is the marker.

## License

Apache 2.0.
